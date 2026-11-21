package app.pcryoxy.secure

import android.content.Context
import java.io.File
import java.security.KeyStore
import java.util.UUID

/**
 * Call from a same-app-UID Android test host, not an IPC endpoint.
 * prepare -> terminate the test process -> verify -> cleanup tests real restart.
 * The test host saves only Proof in its private harness state and calls cleanup
 * in finally after verify. Never emit fixture bytes or aliases to app sinks.
 * There is no host stub/emulator substitute for the Keystore device run.
 */
object SecretStoreDeviceChecks {
    class Proof internal constructor(val namespace: String, val version: ByteArray)

    fun prepare(context: Context): Proof {
        val namespace = "pc03test-" + UUID.randomUUID().toString().replace("-", "")
        val root = File(context.noBackupFilesDir, namespace)
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        check(!root.exists() && !keys.containsAlias("pCryoxy.secure.v1.$namespace.aes") &&
            !keys.containsAlias("pCryoxy.secure.v1.$namespace.hmac"))
        val proof = Proof(namespace, ByteArray(16) { it.toByte() })
        val value = ByteArray(4097) { 81 }
        var prepared = false
        try {
            val store = SecretStore(context, namespace, true)
            val aad = byteArrayOf(1, 2, 3)
            val version = proof.version
            val sealed = store.seal(value, aad)
            store.persistVersion(version, sealed)
            equalAndWipe(store.unseal(store.readVersion(version), aad), value)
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
            return proof
        } finally {
            value.fill(0)
            if (!prepared) cleanup(context, proof)
        }
    }

    fun verify(context: Context, proof: Proof) {
        check(proof.namespace.matches(Regex("pc03test-[a-f0-9]{32}")))
        val store = SecretStore(context, proof.namespace, false)
        val old = store.readVersion(proof.version)
        val plaintext = store.unseal(old, byteArrayOf(1, 2, 3))
        try { check(plaintext.contentEquals(ByteArray(4097) { 81 })) }
        finally { plaintext.fill(0) }
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keys.deleteEntry("pCryoxy.secure.v1.${proof.namespace}.aes")
        expect(2) { store.unseal(old, byteArrayOf(1, 2, 3)) }
        expect(2) { store.seal(byteArrayOf(81), byteArrayOf(1, 2, 3)) }
        expect(2) { store.persistVersion(ByteArray(16) { 42 }, old) }
        check(store.readVersion(proof.version).contentEquals(old))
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
            check(file.isFile && file.name.matches(Regex("[a-f0-9]{32}\\.vault(\\.pending)?")))
            check(file.delete())
        }
        check(root.delete())
    }

    private fun equalAndWipe(actual: ByteArray, expected: ByteArray) {
        try { check(actual.contentEquals(expected)) }
        finally { actual.fill(0) }
    }

    private fun expect(code: Int, body: () -> Any?) {
        try { body(); error("expected safe failure") }
        catch (failure: SecretStore.Failure) { check(failure.code == code) }
    }
}
