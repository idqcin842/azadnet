package com.azadnet.app.net

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Port of Go package internal/xcrypto and worker/core.mjs. The three
 * implementations share HKDF vectors (see tests) and must stay in lockstep:
 *
 *  - keys:  HKDF-SHA256(psk, salt="azadnet-v1", info=LABEL, 32)
 *  - seal:  nonce(12) || AES-256-GCM(ciphertext||tag)
 *  - auth:  HMAC-SHA256(authKey, ts + "." + hex(sha256(body)))
 */
object Crypto {

    const val SALT = "azadnet-v1"
    const val LABEL_PSK = "psk-v1"
    const val LABEL_FRAME = "frame-v1"
    const val LABEL_AUTH = "auth-v1"
    const val AUTH_WINDOW_SEC = 300L
    const val EMPTY_DIGEST =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    data class Keys(val seal: ByteArray, val auth: ByteArray) {
        override fun equals(other: Any?) = other is Keys && seal.contentEquals(other.seal) && auth.contentEquals(other.auth)
        override fun hashCode() = 31 * seal.contentHashCode() + auth.contentHashCode()
    }

    // ------------------------------------------------------------- HKDF

    /** RFC 5869 HKDF-SHA256. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        require(length > 0) { "length" }
        // Extract: PRK = HMAC-Hash(salt, IKM)
        val prk = hmacSha256(salt, ikm)
        // Expand: T(0) = empty; T(i) = HMAC(PRK, T(i-1) || info || i)
        val infoBytes = info.toByteArray(Charsets.UTF_8)
        val blocks = (length + 31) / 32
        val out = ByteArray(blocks * 32)
        var t = ByteArray(0)
        for (i in 1..blocks) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(infoBytes)
            mac.update(byteArrayOf(i.toByte()))
            t = mac.doFinal()
            t.copyInto(out, (i - 1) * 32)
        }
        return out.copyOf(length)
    }

    fun deriveKey(ikm: ByteArray, label: String): ByteArray =
        hkdfSha256(ikm, SALT.toByteArray(Charsets.UTF_8), label, 32)

    fun deriveKeys(psk: ByteArray): Keys =
        Keys(deriveKey(psk, LABEL_FRAME), deriveKey(psk, LABEL_AUTH))

    /** psk = HKDF(random32B64 || SHA256(botToken), info="psk-v1"). */
    fun deriveInstallPsk(random32B64: String, botToken: String): ByteArray {
        val ikm = random32B64.toByteArray(Charsets.UTF_8) + sha256(botToken.toByteArray(Charsets.UTF_8))
        return deriveKey(ikm, LABEL_PSK)
    }

    // ------------------------------------------------------------- seal

    fun seal(key: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        SecureRandom().nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(plaintext)
    }

    fun open(key: ByteArray, msg: ByteArray): ByteArray {
        if (msg.size < 12) throw SecurityException("xcrypto: message authentication failed")
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, msg.copyOfRange(0, 12))
            )
            cipher.doFinal(msg, 12, msg.size - 12)
        } catch (e: Exception) {
            throw SecurityException("xcrypto: message authentication failed")
        }
    }

    // ------------------------------------------------------------- auth

    fun authHeaders(authKey: ByteArray, body: ByteArray, nowSec: Long): Pair<String, String> {
        val ts = nowSec.toString()
        return ts to computeMac(authKey, ts, body)
    }

    fun computeMac(authKey: ByteArray, ts: String, body: ByteArray): String {
        val digest = if (body.isEmpty()) EMPTY_DIGEST else hex(sha256(body))
        return hmacHex(authKey, "$ts.$digest")
    }

    fun checkAuth(authKey: ByteArray, ts: String, mac: String, body: ByteArray, nowSec: Long): Boolean {
        val t = ts.toLongOrNull() ?: return false
        if (kotlin.math.abs(nowSec - t) > AUTH_WINDOW_SEC) return false
        val want = computeMac(authKey, ts, body).toByteArray(Charsets.US_ASCII)
        val got = mac.toByteArray(Charsets.US_ASCII)
        return MessageDigest.isEqual(want, got)
    }

    // ------------------------------------------------------------- misc

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }

    private fun hmacHex(key: ByteArray, msg: String): String =
        hex(hmacSha256(key, msg.toByteArray(Charsets.UTF_8)))
}
