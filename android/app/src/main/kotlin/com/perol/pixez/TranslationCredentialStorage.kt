package com.perol.pixez

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StandardMethodCodec
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Stores the translation settings without a separate RSA-wrapped data key. */
internal object TranslationCredentialStorage {
    private const val CHANNEL = "pixez/translation_credentials"
    private const val KEY_ALIAS = "pixez.translation.credentials.v2"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val CIPHER = "AES/GCM/NoPadding"
    private const val IV_SIZE = 12
    private const val TAG_BITS = 128
    private const val VERSION: Byte = 1

    fun register(context: Context, messenger: BinaryMessenger) {
        val file = AtomicFile(File(context.noBackupFilesDir, "translation_credentials_v2"))
        MethodChannel(messenger, CHANNEL, StandardMethodCodec.INSTANCE, messenger.makeBackgroundTaskQueue())
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "read" -> result.success(read(file))
                        "write" -> {
                            val value = call.arguments as? String
                            if (value == null) {
                                result.error("INVALID_ARGUMENT", "Missing settings", null)
                            } else {
                                write(file, value)
                                result.success(null)
                            }
                        }
                        else -> result.notImplemented()
                    }
                } catch (error: Exception) {
                    // Do not log credential data, file contents or method arguments.
                    Log.w("PixezTranslationStorage", "${call.method} failed: ${error.javaClass.simpleName}")
                    result.error("CREDENTIAL_STORAGE_FAILED", "Translation storage failed", null)
                }
            }
    }

    @Synchronized
    private fun read(file: AtomicFile): String? {
        val contents = try {
            file.readFully()
        } catch (error: FileNotFoundException) {
            if (file.baseFile.exists()) throw error
            return null
        }
        require(contents.size >= 1 + IV_SIZE + TAG_BITS / 8 && contents[0] == VERSION)
        val cipher = Cipher.getInstance(CIPHER)
        val iv = contents.copyOfRange(1, 1 + IV_SIZE)
        cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(contents, 1 + IV_SIZE, contents.size - 1 - IV_SIZE)
            .toString(Charsets.UTF_8)
    }

    @Synchronized
    private fun write(file: AtomicFile, value: String) {
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, key(create = !file.baseFile.exists()))
        check(cipher.iv.size == IV_SIZE)
        val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val output = file.startWrite()
        try {
            output.write(VERSION.toInt())
            output.write(cipher.iv)
            output.write(encrypted)
            output.fd.sync()
            file.finishWrite(output)
        } catch (error: Exception) {
            file.failWrite(output)
            throw error
        }
        check(read(file) == value)
    }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        val existing = store.getKey(KEY_ALIAS, null)
        if (existing != null) return existing as SecretKey
        check(create) { "Credential encryption key missing" }
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
            init(spec)
            generateKey()
        }
    }
}
