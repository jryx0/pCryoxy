package app.pcryoxy.secure

import android.content.Context
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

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
            checkDirectory(parent)
            if (create) {
                if (root.exists() || store.containsAlias(aesAlias) || store.containsAlias(hmacAlias)) {
                    throw Failure(6)
                }
                if (!root.mkdir()) throw Failure(1)
                Os.chmod(root.path, 0x1c0) // 0700
                checkDirectory(root)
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
            checkDirectory(root)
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

    private fun checkDirectory(file: File) {
        val stat = Os.lstat(file.path)
        if (!OsConstants.S_ISDIR(stat.st_mode) || stat.st_uid != Process.myUid() ||
            stat.st_mode and 0x3f != 0) throw Failure(1)
    }

    private fun checkStorage() {
        checkDirectory(parent)
        checkDirectory(root)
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
        val final = File(root, name(version))
        val pending = File(root, final.name + ".pending")
        val fd = Os.open(pending.path, OsConstants.O_WRONLY or OsConstants.O_CREAT or
            OsConstants.O_EXCL or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0x180)
        try {
            checkFile(fd)
            var offset = 0
            while (offset < value.size) {
                val n = Os.write(fd, value, offset, value.size - offset)
                if (n <= 0) throw Failure(5)
                offset += n
            }
            Os.fsync(fd)
        } finally { Os.close(fd) }
        try {
            // No replace: a caller cannot overwrite an immutable version.
            // A crash between link/unlink leaves a deliberately unusable
            // two-link candidate, not a committed IR/vault pair.
            Os.link(pending.path, final.path)
            syncDirectory()
            Os.remove(pending.path)
            syncDirectory()
        } catch (_: Exception) { throw Failure(5) }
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
}
