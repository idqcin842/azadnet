package com.azadnet.app

import com.azadnet.app.net.FrameCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class FrameCodecTest {

    @Test
    fun encodeDecodeRoundTrip() {
        val frames = listOf(
            FrameCodec.Frame(FrameCodec.T_OPEN, 1, "example.com:443".toByteArray()),
            FrameCodec.Frame(FrameCodec.T_DATA, 42, ByteArray(1000) { 0xAB.toByte() }),
            FrameCodec.Frame(FrameCodec.T_CLOSE, 7),
        )
        val got = FrameCodec.decodeAll(FrameCodec.encodeMany(frames))
        assertEquals(frames, got)
    }

    @Test(expected = IllegalArgumentException::class)
    fun decodeRejectsTruncation() {
        val buf = FrameCodec.encode(FrameCodec.Frame(FrameCodec.T_DATA, 3, "hello".toByteArray()))
        FrameCodec.decodeAll(buf.copyOfRange(0, buf.size - 1))
    }

    @Test(expected = IllegalArgumentException::class)
    fun decodeRejectsOversize() {
        byteArrayOf(2, 0, 0, 0, 1, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())
            .let { FrameCodec.decodeAll(it) }
    }

    @Test
    fun emptyBuffer() {
        assertEquals(emptyList<FrameCodec.Frame>(), FrameCodec.decodeAll(ByteArray(0)))
    }

    @Test
    fun manyFramesOneBuffer() {
        val frames = (1..16).map { FrameCodec.Frame(FrameCodec.T_DATA, it, byteArrayOf(it.toByte())) }
        val got = FrameCodec.decodeAll(FrameCodec.encodeMany(frames))
        assertEquals(16, got.size)
        frames.forEachIndexed { i, f ->
            assertEquals(f.sid, got[i].sid)
            assertArrayEquals(f.payload, got[i].payload)
        }
    }
}
