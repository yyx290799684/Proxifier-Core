package com.yangyx.proxy.data.model

/**
 * Immutable snapshot of transparent proxy TCP and local DNS thread-pool usage.
 */
data class PoolSnapshot(
    val timestampMs: Long = System.currentTimeMillis(),
    val tcpActiveSockets: Int = 0,
    val tcpActiveRelays: Int = 0,
    val tcpActiveThreads: Int = 0,
    val tcpPoolSize: Int = 0,
    val tcpMaxThreads: Int = 512,
    val dnsActiveThreads: Int = 0,
    val dnsPoolSize: Int = 0,
    val dnsMaxThreads: Int = 64,
    val dnsQueueSize: Int = 0,
    val dnsQueueCapacity: Int = 256
) {
    val tcpUtilization: Float
        get() = if (tcpMaxThreads > 0) (tcpActiveThreads.toFloat() / tcpMaxThreads).coerceIn(0f, 1f) else 0f

    val dnsUtilization: Float
        get() = if (dnsMaxThreads > 0) (dnsActiveThreads.toFloat() / dnsMaxThreads).coerceIn(0f, 1f) else 0f

    val dnsQueueUtilization: Float
        get() = if (dnsQueueCapacity > 0) (dnsQueueSize.toFloat() / dnsQueueCapacity).coerceIn(0f, 1f) else 0f
}
