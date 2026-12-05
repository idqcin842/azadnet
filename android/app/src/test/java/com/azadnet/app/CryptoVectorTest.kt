package com.azadnet.app

import com.azadnet.app.net.Crypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cross-language vectors: these exact values are asserted by the Go tests
 * (internal/xcrypto/seal_test.go) and the worker tests (worker/core.test.mjs)
 * as well — HKDF-SHA256(salt="azadnet-v1", ikm="azadnet-vector-ikm").
 */
class CryptoVectorTest {

    private val ikm = "azadnet-vector-ikm".toByteArray(Charsets.UTF_8)

    @Test
    fun hkdfMatchesGoAndJsVectors() {
        assertEquals(
            "eb7e2efdbc6563c33ab31e20a57feba991a31503b0c73f19a4e5dbdb59d0c19c",
            Crypto.hex(Crypto.deriveKey(ikm, Crypto.LABEL_FRAME)),
        )
        assertEquals(
            "05c62515bfc8e64019044b5c436f30a51f314517760937a7a41c5dda2e768f4d",
            Crypto.hex(Crypto.deriveKey(ikm, Crypto.LABEL_AUTH)),
        )
    }

    @Test
    fun deriveKeysSplits() {
        val k = Crypto.deriveKeys(ikm)
        assertArrayEquals(Crypto.deriveKey(ikm, Crypto.LABEL_FRAME), k.seal)
        assertArrayEquals(Crypto.deriveKey(ikm, Crypto.LABEL_AUTH), k.auth)
    }

    @Test
    fun sealOpenRoundTrip() {
        val key = Crypto.deriveKey("psk".toByteArray(), Crypto.LABEL_FRAME)
        val msg = "salam donya — hello, این یک تست است".toByteArray(Charsets.UTF_8)
        val sealed = Crypto.seal(key, msg)
        assertFalse(sealed.contentEquals(msg))
        assertArrayEquals(msg, Crypto.open(key, sealed))
    }

    @Test(expected = SecurityException::class)
    fun openRejectsWrongKey() {
        val a = Crypto.deriveKey("a".toByteArray(), Crypto.LABEL_FRAME)
        val b = Crypto.deriveKey("b".toByteArray(), Crypto.LABEL_FRAME)
        Crypto.open(b, Crypto.seal(a, "x".toByteArray()))
    }

    @Test(expected = SecurityException::class)
    fun openRejectsTampering() {
        val key = Crypto.deriveKey("a".toByteArray(), Crypto.LABEL_FRAME)
        val sealed = Crypto.seal(key, "payload".toByteArray())
        sealed[sealed.size - 1] = (sealed[sealed.size - 1].toInt() xor 0xFF).toByte()
        Crypto.open(key, sealed)
    }

    @Test
    fun authHeadersValidateAndExpire() {
        val authKey = Crypto.deriveKey("psk".toByteArray(), Crypto.LABEL_AUTH)
        val body = "request-body".toByteArray()
        val now = 1_700_000_000L
        val (ts, mac) = Crypto.authHeaders(authKey, body, now)
        assertTrue(Crypto.checkAuth(authKey, ts, mac, body, now))
        assertFalse(Crypto.checkAuth(authKey, ts, mac, "other".toByteArray(), now))
        assertFalse(Crypto.checkAuth(authKey, ts, mac, body, now + 600))
        assertFalse(Crypto.checkAuth(authKey, ts, mac, body, now - 600))
        assertFalse(Crypto.checkAuth(authKey, "nan", mac, body, now))
    }

    @Test
    fun emptyBodyAuthRoundTrip() {
        val authKey = Crypto.deriveKey("psk".toByteArray(), Crypto.LABEL_AUTH)
        val (ts, mac) = Crypto.authHeaders(authKey, ByteArray(0), 1_700_000_000L)
        assertTrue(Crypto.checkAuth(authKey, ts, mac, ByteArray(0), 1_700_000_000L))
        assertEquals(Crypto.EMPTY_DIGEST, Crypto.hex(Crypto.sha256(ByteArray(0))))
    }

    @Test
    fun installPskDependsOnBotToken() {
        val a = Crypto.deriveInstallPsk("rnd", "123:ABC")
        val b = Crypto.deriveInstallPsk("rnd", "123:ABC")
        val c = Crypto.deriveInstallPsk("rnd", "123:XYZ")
        assertArrayEquals(a, b)
        assertFalse(a.contentEquals(c))
    }
}
