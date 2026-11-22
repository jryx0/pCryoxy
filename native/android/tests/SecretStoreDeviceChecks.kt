package app.pcryoxy.secure

import android.content.Context
import android.system.Os
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.UUID

/**
 * Call from a same-app-UID Android test host, not an IPC endpoint.
 * prepare -> terminate the test process -> verify -> cleanup tests real restart.
 * The test host saves only Proof in its private harness state and calls cleanup
 * in finally after verify. Never emit fixture bytes or aliases to app sinks.
 * There is no host stub/emulator substitute for the Keystore device run.
 */
object SecretStoreDeviceChecks {
    class ProbeResult internal constructor(val ciphertextSha256: String, val failureCode: Int)

    class Proof internal constructor(
        val namespace: String,
        val version: ByteArray,
        val ciphertextSha256: String
    )

    fun recoverStalePending(context: Context) {
        val namespace = "pc03test-" + UUID.randomUUID().toString().replace("-", "")
        val root = File(context.noBackupFilesDir, namespace)
        val version = ByteArray(16) { 42 }
        val proof = Proof(namespace, version, "")
        val value = ByteArray(257) { 81 }
        val aad = byteArrayOf(1, 2, 3)
        try {
            val store = SecretStore(context, namespace, true)
            val sealed = store.seal(value, aad)
            val pending = File(root, versionName(version) + ".pending")
            FileOutputStream(pending).use { output ->
                Os.chmod(pending.path, 0x180)
                output.write(byteArrayOf(0, 1, 2))
                output.fd.sync()
            }
            check(pending.exists())
            store.persistVersion(version, sealed)
            check(!pending.exists())
            val reopened = store.unseal(store.readVersion(version), aad)
            try { check(reopened.contentEquals(value)) }
            finally { reopened.fill(0) }
        } finally {
            value.fill(0)
            cleanup(context, proof)
        }
    }

    fun prepare(context: Context): Proof {
        val namespace = "pc03test-" + UUID.randomUUID().toString().replace("-", "")
        val root = File(context.noBackupFilesDir, namespace)
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        check(!root.exists() && !keys.containsAlias("pCryoxy.secure.v1.$namespace.aes") &&
            !keys.containsAlias("pCryoxy.secure.v1.$namespace.hmac"))
        val proof = Proof(namespace, ByteArray(16) { it.toByte() }, "")
        val value = ByteArray(4097) { 81 }
        var prepared = false
        try {
            val store = SecretStore(context, namespace, true)
            val aad = byteArrayOf(1, 2, 3)
            val version = proof.version
            val sealed = store.seal(value, aad)
            store.persistVersion(version, sealed)
            expect(6) { store.persistVersion(version, sealed) }
            equalAndWipe(store.unseal(store.readVersion(version), aad), value)
            val raceVersion = ByteArray(16) { 42 }
            val raceA = store.seal(byteArrayOf(11), aad)
            val raceB = store.seal(byteArrayOf(12), aad)
            val start = CountDownLatch(1)
            val outcomes = Collections.synchronizedList(mutableListOf<Int>())
            val writers = listOf(raceA, raceB).map { ciphertext ->
                Thread {
                    start.await()
                    try {
                        store.persistVersion(raceVersion, ciphertext)
                        outcomes.add(0)
                    } catch (failure: SecretStore.Failure) {
                        outcomes.add(failure.code)
                    }
                }
            }
            writers.forEach { it.start() }
            start.countDown()
            writers.forEach { it.join() }
            check(outcomes.size == 2 && outcomes.count { it == 0 } == 1 &&
                outcomes.count { it == 6 } == 1)
            val raced = store.readVersion(raceVersion)
            check(raced.contentEquals(raceA) || raced.contentEquals(raceB))
            val racedPlaintext = store.unseal(raced, aad)
            try {
                check(racedPlaintext.contentEquals(byteArrayOf(11)) ||
                    racedPlaintext.contentEquals(byteArrayOf(12)))
            } finally { racedPlaintext.fill(0) }
            val reopened = SecretStore(context, namespace, false)
            check(store.credentialId(value).contentEquals(reopened.credentialId(value)))
            expect(6) { SecretStore(context, namespace, true) }
            val held = File(context.noBackupFilesDir, "$namespace-held")
            check(!held.exists() && root.renameTo(held))
            try {
                expect(6) { SecretStore(context, namespace, true) }
                check(!root.exists())
            } finally { check(held.renameTo(root)) }
            equalAndWipe(reopened.unseal(sealed, aad), value)
            val corrupt = sealed.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
            expect(3) { reopened.unseal(corrupt, aad) }
            prepared = true
            return Proof(namespace, version, sha256(sealed))
        } finally {
            value.fill(0)
            if (!prepared) cleanup(context, proof)
        }
    }

    fun verify(context: Context, proof: Proof): String {
        check(proof.namespace.matches(Regex("pc03test-[a-f0-9]{32}")))
        val store = SecretStore(context, proof.namespace, false)
        val old = store.readVersion(proof.version)
        val hash = sha256(old)
        check(proof.ciphertextSha256.isEmpty() || hash == proof.ciphertextSha256)
        val plaintext = store.unseal(old, byteArrayOf(1, 2, 3))
        try { check(plaintext.contentEquals(ByteArray(4097) { 81 })) }
        finally { plaintext.fill(0) }
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keys.deleteEntry("pCryoxy.secure.v1.${proof.namespace}.aes")
        expect(2) { store.unseal(old, byteArrayOf(1, 2, 3)) }
        expect(2) { store.seal(byteArrayOf(81), byteArrayOf(1, 2, 3)) }
        expect(2) { store.persistVersion(ByteArray(16) { 42 }, old) }
        check(store.readVersion(proof.version).contentEquals(old))
        return hash
    }

    fun exportCiphertext(context: Context, proof: Proof): ByteArray {
        check(proof.namespace.matches(Regex("pc03test-[a-f0-9]{32}")))
        val bytes = SecretStore(context, proof.namespace, false).readVersion(proof.version)
        check(proof.ciphertextSha256.isEmpty() || sha256(bytes) == proof.ciphertextSha256)
        return bytes
    }

    fun probeOldCiphertext(
        context: Context,
        namespace: String,
        ciphertext: ByteArray,
        expectedSha256: String
    ): ProbeResult {
        check(namespace.matches(Regex("pc03test-[a-f0-9]{32}")))
        val hash = sha256(ciphertext)
        check(hash == expectedSha256)
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        check(!keys.containsAlias("pCryoxy.secure.v1.$namespace.aes"))
        check(!keys.containsAlias("pCryoxy.secure.v1.$namespace.hmac"))
        val root = File(context.noBackupFilesDir, namespace)
        check(!root.exists() && root.mkdir())
        val failureCode = try {
            Os.chmod(root.path, 0x1c0)
            expect(2) {
                SecretStore(context, namespace, false).unseal(ciphertext, byteArrayOf(1, 2, 3))
            }
        } finally { check(root.delete()) }
        check(!keys.containsAlias("pCryoxy.secure.v1.$namespace.aes"))
        check(!keys.containsAlias("pCryoxy.secure.v1.$namespace.hmac"))
        return ProbeResult(hash, failureCode)
    }

    fun cleanup(context: Context, proof: Proof) {
        check(proof.namespace.matches(Regex("pc03test-[a-f0-9]{32}")))
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        for (suffix in listOf("aes", "hmac")) {
            keys.deleteEntry("pCryoxy.secure.v1.${proof.namespace}.$suffix")
        }
        val root = File(context.noBackupFilesDir, proof.namespace)
        if (!root.exists()) return
        for (file in root.listFiles() ?: emptyArray()) {
            check(file.isFile && (file.name == SecretStore.PERSIST_LOCK_FILE ||
                file.name.matches(Regex("[a-f0-9]{32}\\.vault(\\.pending)?"))))
            check(file.delete())
        }
        check(root.delete())
    }

    private fun equalAndWipe(actual: ByteArray, expected: ByteArray) {
        try { check(actual.contentEquals(expected)) }
        finally { actual.fill(0) }
    }

    private fun versionName(version: ByteArray): String =
        version.joinToString("") { "%02x".format(it.toInt() and 255) } + ".vault"

    private fun expect(code: Int, body: () -> Any?): Int {
        try { body(); error("expected safe failure") }
        catch (failure: SecretStore.Failure) {
            check(failure.code == code)
            return failure.code
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 255) }
}
