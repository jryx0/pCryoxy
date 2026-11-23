package app.pcryoxy.secure

import android.content.Context
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import android.system.ErrnoException
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Trusted :proxy backend only. This class is not a Binder/Tauri secret getter.
 * PC-11 must integrate it in the service process; device acceptance is separate.
 * Namespace is stable and control-plane tokens require a separate namespace.
 * The framework app-private ancestry is trusted; root/hostile same-UID code and
 * shared-UID package isolation are not security boundaries of this adapter.
 */
class SecretStore(context: Context, namespace: String, create: Boolean) {
    class Failure(val code: Int) : Exception("secure_store_failure")

    private val parent: File
    private val root: File
    private val aesAlias: String
    private val hmacAlias: String
    private val store = guarded { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    init {
        if (!namespace.matches(Regex("[a-zA-Z0-9_-]{1,64}"))) throw Failure(1)
        parent = context.applicationContext.noBackupFilesDir
        root = File(parent, namespace)
        aesAlias = "pCryoxy.secure.v1.$namespace.aes"
        hmacAlias = "pCryoxy.secure.v1.$namespace.hmac"
        guarded {
            checkParentDirectory(parent)
            if (create) {
                if (root.exists() || store.containsAlias(aesAlias) || store.containsAlias(hmacAlias)) {
                    throw Failure(6)
                }
                if (!root.mkdir()) throw Failure(1)
                Os.chmod(root.path, 0x1c0) // 0700
                checkNamespaceDirectory(root)
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                    init(KeyGenParameterSpec.Builder(aesAlias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setRandomizedEncryptionRequired(true).setUserAuthenticationRequired(false).build())
                }.generateKey()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").apply {
                    init(KeyGenParameterSpec.Builder(hmacAlias, KeyProperties.PURPOSE_SIGN)
                        .setKeySize(256).setUserAuthenticationRequired(false).build())
                }.generateKey()
            }
            checkNamespaceDirectory(root)
            key(aesAlias)
            key(hmacAlias)
        }
    }

    private fun <T> guarded(body: () -> T): T {
        try { return body() }
        catch (failure: Failure) { throw failure }
        catch (_: java.security.UnrecoverableKeyException) { throw Failure(2) }
        catch (_: android.security.keystore.KeyPermanentlyInvalidatedException) { throw Failure(2) }
        catch (_: javax.crypto.AEADBadTagException) { throw Failure(3) }
        catch (error: android.system.ErrnoException) {
            throw Failure(when (error.errno) {
                OsConstants.EACCES, OsConstants.EPERM -> 1
                OsConstants.ENOENT -> 7
                OsConstants.EEXIST -> 6
                else -> 9
            })
        }
        catch (_: java.io.IOException) { throw Failure(9) }
        catch (_: SecurityException) { throw Failure(1) }
        catch (_: Exception) { throw Failure(2) }
    }

    private fun key(alias: String): SecretKey =
        (store.getKey(alias, null) as? SecretKey) ?: throw Failure(2)

    private fun checkParentDirectory(file: File) {
        val stat = Os.lstat(file.path)
        // API 29 exposes noBackupFilesDir as 0771; group write is framework-owned.
        if (!OsConstants.S_ISDIR(stat.st_mode) || stat.st_uid != Process.myUid() ||
            stat.st_mode and 0x2 != 0) throw Failure(1)
    }

    private fun checkNamespaceDirectory(file: File) {
        val stat = Os.lstat(file.path)
        if (!OsConstants.S_ISDIR(stat.st_mode) || stat.st_uid != Process.myUid() ||
            stat.st_mode and 0x3f != 0) throw Failure(1)
    }

    private fun checkStorage() {
        checkParentDirectory(parent)
        checkNamespaceDirectory(root)
    }

    fun seal(value: ByteArray, aad: ByteArray): ByteArray = guarded {
        checkStorage()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(aesAlias))
        cipher.updateAAD(aad)
        val iv = cipher.iv
        if (iv.size != 12) throw Failure(3)
        byteArrayOf(1) + iv + cipher.doFinal(value)
    }

    fun unseal(value: ByteArray, aad: ByteArray): ByteArray = guarded {
        checkStorage()
        if (value.size < 29 || value[0] != 1.toByte()) throw Failure(3)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(aesAlias), GCMParameterSpec(128, value, 1, 12))
        cipher.updateAAD(aad)
        cipher.doFinal(value, 13, value.size - 13)
    }

    fun credentialId(value: ByteArray): ByteArray = guarded {
        checkStorage()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key(hmacAlias))
        mac.update("pcryoxy-credential-v1".toByteArray(Charsets.US_ASCII))
        mac.update(ByteBuffer.allocate(8).putLong(value.size.toLong()).array())
        mac.doFinal(value)
    }

    private fun name(version: ByteArray): String {
        if (version.size != 16) throw Failure(3)
        return version.joinToString("") { "%02x".format(it.toInt() and 255) } + ".vault"
    }

    private fun checkFile(fd: java.io.FileDescriptor) {
        val stat = Os.fstat(fd)
        if (!OsConstants.S_ISREG(stat.st_mode) || stat.st_uid != Process.myUid() ||
            stat.st_mode and 0x1ff != 0x180 || stat.st_nlink != 1L) throw Failure(1)
    }

    fun readVersion(version: ByteArray): ByteArray = guarded {
        checkStorage()
        val fd = Os.open(File(root, name(version)).path,
            OsConstants.O_RDONLY or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        try {
            checkFile(fd)
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val n = Os.read(fd, buffer, 0, buffer.size)
                if (n == 0) break
                if (out.size().toLong() + n > 64L * 1024 * 1024 + 29) throw Failure(4)
                out.write(buffer, 0, n)
            }
            out.toByteArray()
        } finally { Os.close(fd) }
    }

    fun persistVersion(version: ByteArray, value: ByteArray) = guarded {
        checkStorage()
        key(aesAlias)
        key(hmacAlias)
        withPersistenceLock {
            checkStorage()
            val final = File(root, name(version))
            val pending = File(root, final.name + ".pending")
            removePendingIfPresent(pending)
            val fd = Os.open(pending.path, OsConstants.O_WRONLY or OsConstants.O_CREAT or
                OsConstants.O_EXCL or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0x180)
            var pendingCreated = true
            try {
                FileOutputStream(fd).use { output ->
                    checkFile(fd)
                    output.write(value)
                    output.fd.sync()
                }
                verifyPending(pending, value)
                ensureFinalAbsent(final)
                Os.rename(pending.path, final.path)
                pendingCreated = false
                syncDirectory()
            } finally {
                if (pendingCreated) removePendingIfPresent(pending)
            }
        }
    }

    private fun removePendingIfPresent(pending: File) {
        val fd = try {
            Os.open(pending.path, OsConstants.O_RDONLY or
                OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        } catch (error: ErrnoException) {
            if (error.errno == OsConstants.ENOENT) return
            throw error
        }
        try { checkFile(fd) }
        finally { Os.close(fd) }
        Os.remove(pending.path)
    }

    private fun verifyPending(pending: File, expected: ByteArray) {
        val fd = Os.open(pending.path, OsConstants.O_RDONLY or
            OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        try {
            checkFile(fd)
            val buffer = ByteArray(8192)
            var offset = 0
            try {
                while (true) {
                    val count = Os.read(fd, buffer, 0, buffer.size)
                    if (count == 0) break
                    if (offset + count > expected.size) throw Failure(5)
                    for (index in 0 until count) {
                        if (buffer[index] != expected[offset + index]) throw Failure(5)
                    }
                    offset += count
                }
                if (offset != expected.size) throw Failure(5)
            } finally {
                buffer.fill(0)
            }
        } finally {
            Os.close(fd)
        }
    }

    private fun withPersistenceLock(body: () -> Unit) {
        PROCESS_PERSIST_LOCK.withLock {
            val fd = Os.open(File(root, PERSIST_LOCK_FILE).path,
                OsConstants.O_RDWR or OsConstants.O_CREAT or
                    OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0x180)
            FileOutputStream(fd).use { output ->
                checkFile(fd)
                val lock = output.channel.lock()
                try { body() }
                finally { lock.release() }
            }
        }
    }

    private fun ensureFinalAbsent(final: File) {
        try {
            Os.lstat(final.path)
            throw Failure(6)
        } catch (error: ErrnoException) {
            if (error.errno != OsConstants.ENOENT) throw error
        }
    }

    private fun syncDirectory() {
        checkStorage()
        val fd = Os.open(root.path, OsConstants.O_RDONLY or
            OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        try {
            val stat = Os.fstat(fd)
            if (!OsConstants.S_ISDIR(stat.st_mode) || stat.st_uid != Process.myUid() ||
                stat.st_mode and 0x3f != 0) throw Failure(1)
            Os.fsync(fd)
        } finally { Os.close(fd) }
    }

    companion object {
        internal const val PERSIST_LOCK_FILE = ".persist.lock"
        private val PROCESS_PERSIST_LOCK = ReentrantLock()
    }
}
