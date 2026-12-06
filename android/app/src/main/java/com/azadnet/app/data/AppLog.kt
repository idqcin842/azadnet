package com.azadnet.app.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * In-app log ring buffer. Every subsystem logs here so the user can see
 * exactly what happened (and copy it) when something goes wrong.
 */
object AppLog {

    enum class Level { D, I, W, E }

    data class Entry(val ts: Long, val level: Level, val tag: String, val msg: String)

    private const val MAX = 800
    private val lock = Any()
    private val buf = ArrayDeque<Entry>()
    private val _version = MutableStateFlow(0)

    /** Bumped on every change — Compose collects this to recompose. */
    val version: StateFlow<Int> = _version

    fun log(level: Level, tag: String, msg: String) {
        val e = Entry(System.currentTimeMillis(), level, tag, msg)
        synchronized(lock) {
            buf.addLast(e)
            while (buf.size > MAX) buf.removeFirst()
        }
        _version.value = _version.value + 1
    }

    fun d(tag: String, msg: String) = log(Level.D, tag, msg)
    fun i(tag: String, msg: String) = log(Level.I, tag, msg)
    fun w(tag: String, msg: String) = log(Level.W, tag, msg)
    fun e(tag: String, msg: String) = log(Level.E, tag, msg)

    fun snapshot(): List<Entry> = synchronized(lock) { buf.toList() }

    fun clear() {
        synchronized(lock) { buf.clear() }
        _version.value = _version.value + 1
    }

    fun fmt(e: Entry): String {
        val t = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US)
            .format(java.util.Date(e.ts))
        return "$t ${e.level} [${e.tag}] ${e.msg}"
    }

    fun copyText(): String = snapshot().joinToString("\n") { fmt(it) }
}
