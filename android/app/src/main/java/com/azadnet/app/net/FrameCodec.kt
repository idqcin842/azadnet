package com.azadnet.app.net

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Port of Go package internal/xrf and worker/core.mjs. */
object FrameCodec {

    const val HEADER_SIZE = 9
    const val MAX_PAYLOAD = 64 * 1024

    const val T_OPEN: Byte = 1
    const val T_DATA: Byte = 2
    const val T_CLOSE: Byte = 3
    const val T_PING: Byte = 4
    const val T_PONG: Byte = 5
    const val T_OK: Byte = 6
    const val T_ERR: Byte = 7

    data class Frame(val type: Byte, val sid: Int, val payload: ByteArray = ByteArray(0)) {
        override fun equals(other: Any?) =
            other is Frame && type == other.type && sid == other.sid && payload.contentEquals(other.payload)

        override fun hashCode() = (31 * (31 * type.toInt() + sid)) + payload.contentHashCode()
    }

    fun encode(frame: Frame): ByteArray {
        require(frame.payload.size <= MAX_PAYLOAD) { "xrf: payload too large" }
        val buf = ByteBuffer.allocate(HEADER_SIZE + frame.payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(frame.type)
        buf.putInt(frame.sid)
        buf.putInt(frame.payload.size)
        buf.put(frame.payload)
        return buf.array()
    }

    fun encodeMany(frames: List<Frame>): ByteArray {
        val out = ByteArrayOutputStream()
        frames.forEach { out.write(encode(it)) }
        return out.toByteArray()
    }

    /** Parses every complete frame; throws on truncation or oversize. */
    fun decodeAll(b: ByteArray): List<Frame> {
        val buf = ByteBuffer.wrap(b).order(ByteOrder.BIG_ENDIAN)
        val out = ArrayList<Frame>()
        while (buf.remaining() > 0) {
            if (buf.remaining() < HEADER_SIZE) throw IllegalArgumentException("xrf: truncated frame")
            val type = buf.get()
            val sid = buf.int
            val len = buf.int
            if (len < 0 || len > MAX_PAYLOAD) throw IllegalArgumentException("xrf: payload too large")
            if (buf.remaining() < len) throw IllegalArgumentException("xrf: truncated frame")
            val payload = ByteArray(len)
            buf.get(payload)
            out.add(Frame(type, sid, payload))
        }
        return out
    }
}
