package com.yangyx.proxy.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QueryStats
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yangyx.proxy.data.model.EngineMode
import com.yangyx.proxy.data.model.PoolSnapshot
import com.yangyx.proxy.ui.theme.CyberPrimary
import com.yangyx.proxy.ui.theme.CyberSecondary
import com.yangyx.proxy.ui.theme.DirectColor
import com.yangyx.proxy.ui.theme.RejectColor
import kotlin.math.ceil

private val WarningColor = Color(0xFFF59E0B)

@Composable
fun PoolStatsCard(
    snapshot: PoolSnapshot,
    history: List<PoolSnapshot>,
    isRunning: Boolean,
    engineMode: EngineMode,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier
) {
    val infiniteTransition = rememberInfiniteTransition(label = "poolPulse")
    val liveAlpha by infiniteTransition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(900),
            repeatMode = RepeatMode.Reverse
        ),
        label = "liveDotAlpha"
    )

    val isKsuMode = engineMode == EngineMode.KERNELSU_TRANSPARENT
    val statusColor = when {
        !isRunning -> MaterialTheme.colorScheme.onSurfaceVariant
        snapshot.tcpUtilization > 0.85f || snapshot.dnsUtilization > 0.85f -> RejectColor
        snapshot.tcpUtilization > 0.6f || snapshot.dnsUtilization > 0.6f -> WarningColor
        else -> DirectColor
    }

    Card(
        modifier = modifier
            .fillMaxWidth()
            .testTag("pool_stats_card"),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(DirectColor.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Default.QueryStats,
                            contentDescription = "线程池与连接监控",
                            tint = DirectColor,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "线程池与连接监控",
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .alpha(if (isRunning && isKsuMode) liveAlpha else 1f)
                                    .clip(CircleShape)
                                    .background(statusColor)
                            )
                            Spacer(modifier = Modifier.width(5.dp))
                            Text(
                                text = when {
                                    !isKsuMode -> "透明代理专用监控 · 实时 1.5s"
                                    isRunning -> "实时刷新 · 每 1.5 秒采样"
                                    else -> "服务未运行 · 待机"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                IconButton(
                    onClick = onRefresh,
                    modifier = Modifier.testTag("btn_refresh_pool_stats")
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "立即刷新线程池状态",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Two Arc Gauges
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                PoolGaugeTile(
                    title = "TCP 转发线程池",
                    activeCount = snapshot.tcpActiveThreads,
                    maxCount = snapshot.tcpMaxThreads,
                    utilization = snapshot.tcpUtilization,
                    subtitleLine1 = "活跃连接 ${snapshot.tcpActiveRelays} · Socket ${snapshot.tcpActiveSockets}",
                    subtitleLine2 = "已分配 ${snapshot.tcpPoolSize} / ${snapshot.tcpMaxThreads}",
                    baseColor = DirectColor,
                    modifier = Modifier.weight(1f)
                )

                PoolGaugeTile(
                    title = "DNS 工作线程池",
                    activeCount = snapshot.dnsActiveThreads,
                    maxCount = snapshot.dnsMaxThreads,
                    utilization = snapshot.dnsUtilization,
                    subtitleLine1 = "等待队列 ${snapshot.dnsQueueSize} / ${snapshot.dnsQueueCapacity}",
                    subtitleLine2 = "已分配 ${snapshot.dnsPoolSize} / ${snapshot.dnsMaxThreads}",
                    baseColor = CyberPrimary,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Linear Utilization Bars
            UtilizationBarRow(
                label = "TCP 线程占用",
                valueText = "${snapshot.tcpActiveThreads}/${snapshot.tcpMaxThreads} (${(snapshot.tcpUtilization * 100).toInt()}%)",
                progress = snapshot.tcpUtilization,
                color = thresholdColor(snapshot.tcpUtilization, DirectColor)
            )
            Spacer(modifier = Modifier.height(8.dp))
            UtilizationBarRow(
                label = "DNS 线程占用",
                valueText = "${snapshot.dnsActiveThreads}/${snapshot.dnsMaxThreads} (${(snapshot.dnsUtilization * 100).toInt()}%)",
                progress = snapshot.dnsUtilization,
                color = thresholdColor(snapshot.dnsUtilization, CyberPrimary)
            )
            Spacer(modifier = Modifier.height(8.dp))
            UtilizationBarRow(
                label = "DNS 队列水位",
                valueText = "${snapshot.dnsQueueSize}/${snapshot.dnsQueueCapacity} (${(snapshot.dnsQueueUtilization * 100).toInt()}%)",
                progress = snapshot.dnsQueueUtilization,
                color = thresholdColor(snapshot.dnsQueueUtilization, CyberSecondary)
            )

            Spacer(modifier = Modifier.height(16.dp))

            // Real-time Trend Chart
            Text(
                text = "近 45 秒趋势曲线",
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))

            PoolHistoryChart(
                history = history,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(132.dp)
                    .testTag("pool_history_chart")
                    .semantics {
                        contentDescription = "线程池近 45 秒趋势图：TCP 活跃线程 ${snapshot.tcpActiveThreads}，活跃连接 ${snapshot.tcpActiveRelays}，DNS 活跃线程 ${snapshot.dnsActiveThreads}"
                    }
            )

            Spacer(modifier = Modifier.height(10.dp))

            // Legend
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically
            ) {
                ChartLegendItem(color = DirectColor, label = "TCP线程")
                ChartLegendItem(color = CyberPrimary, label = "活跃连接")
                ChartLegendItem(color = CyberSecondary, label = "DNS线程")
            }
        }
    }
}

@Composable
private fun PoolGaugeTile(
    title: String,
    activeCount: Int,
    maxCount: Int,
    utilization: Float,
    subtitleLine1: String,
    subtitleLine2: String,
    baseColor: Color,
    modifier: Modifier = Modifier
) {
    val animatedSweep by animateFloatAsState(
        targetValue = utilization * 240f,
        animationSpec = spring(stiffness = 220f, dampingRatio = 0.85f),
        label = "gaugeSweep"
    )
    val gaugeColor by animateColorAsState(
        targetValue = thresholdColor(utilization, baseColor),
        animationSpec = tween(250),
        label = "gaugeColor"
    )
    val trackColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)

    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.28f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(8.dp))

            Box(
                modifier = Modifier.size(96.dp),
                contentAlignment = Alignment.Center
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val strokeWidth = 9.dp.toPx()
                    val inset = strokeWidth / 2f + 2.dp.toPx()
                    val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
                    val topLeft = Offset(inset, inset)

                    // Background arc (240°)
                    drawArc(
                        color = trackColor,
                        startAngle = 150f,
                        sweepAngle = 240f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
                    )
                    // Active arc
                    if (animatedSweep > 0.5f) {
                        drawArc(
                            color = gaugeColor,
                            startAngle = 150f,
                            sweepAngle = animatedSweep,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
                        )
                    }
                }

                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = "$activeCount",
                        style = MaterialTheme.typography.titleLarge.copy(
                            fontWeight = FontWeight.Bold,
                            fontSize = 22.sp
                        ),
                        color = gaugeColor
                    )
                    Text(
                        text = "/ $maxCount",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitleLine1,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitleLine2,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun UtilizationBarRow(
    label: String,
    valueText: String,
    progress: Float,
    color: Color
) {
    val animatedProgress by animateFloatAsState(
        targetValue = progress.coerceIn(0f, 1f),
        animationSpec = spring(stiffness = 220f, dampingRatio = 0.85f),
        label = "barProgress"
    )
    val trackColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = valueText,
                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurface
            )
        }
        Spacer(modifier = Modifier.height(4.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
                .clip(RoundedCornerShape(3.dp))
        ) {
            drawRect(color = trackColor)
            val fillWidth = size.width * animatedProgress
            if (fillWidth > 0f) {
                drawRect(
                    color = color,
                    size = Size(fillWidth, size.height)
                )
            }
        }
    }
}

@Composable
private fun PoolHistoryChart(
    history: List<PoolSnapshot>,
    modifier: Modifier = Modifier
) {
    val gridColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
    val bgColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.22f)
    val labelColor = MaterialTheme.colorScheme.onSurfaceVariant

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(bgColor)
    ) {
        if (history.size < 2) {
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Icon(
                    imageVector = Icons.Default.QueryStats,
                    contentDescription = null,
                    tint = labelColor.copy(alpha = 0.5f),
                    modifier = Modifier.size(28.dp)
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "等待实时采样数据...",
                    style = MaterialTheme.typography.labelSmall,
                    color = labelColor
                )
            }
            return@Box
        }

        val maxObserved = history.maxOf {
            maxOf(it.tcpActiveThreads, it.tcpActiveRelays, it.dnsActiveThreads)
        }
        val yMax = maxOf(16, (ceil(maxObserved / 8.0) * 8).toInt())

        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .padding(start = 10.dp, end = 10.dp, top = 16.dp, bottom = 10.dp)
        ) {
            val w = size.width
            val h = size.height
            val dashEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f), 0f)

            // Horizontal grid lines (0%, 50%, 100%)
            for (frac in listOf(0f, 0.5f, 1f)) {
                val y = h * frac
                drawLine(
                    color = gridColor,
                    start = Offset(0f, y),
                    end = Offset(w, y),
                    strokeWidth = 1.dp.toPx(),
                    pathEffect = if (frac < 1f) dashEffect else null
                )
            }

            val stepX = if (history.size > 1) w / (history.size - 1) else w

            fun buildSeriesPath(selector: (PoolSnapshot) -> Int): Path {
                val path = Path()
                history.forEachIndexed { idx, sample ->
                    val x = idx * stepX
                    val yRatio = (selector(sample).toFloat() / yMax).coerceIn(0f, 1f)
                    val y = h - yRatio * h
                    if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                return path
            }

            // Series 1: TCP Active Threads (with vertical gradient fill)
            val tcpPath = buildSeriesPath { it.tcpActiveThreads }
            val tcpFill = Path().apply {
                addPath(tcpPath)
                lineTo((history.size - 1) * stepX, h)
                lineTo(0f, h)
                close()
            }
            drawPath(
                path = tcpFill,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        DirectColor.copy(alpha = 0.28f),
                        DirectColor.copy(alpha = 0.02f)
                    )
                )
            )
            drawPath(
                path = tcpPath,
                color = DirectColor,
                style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            )

            // Series 2: TCP Active Relays
            val relayPath = buildSeriesPath { it.tcpActiveRelays }
            drawPath(
                path = relayPath,
                color = CyberPrimary,
                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            )

            // Series 3: DNS Active Threads
            val dnsPath = buildSeriesPath { it.dnsActiveThreads }
            drawPath(
                path = dnsPath,
                color = CyberSecondary,
                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            )

            // Latest sample dots
            val lastIdx = history.size - 1
            val last = history[lastIdx]
            val lastX = lastIdx * stepX
            fun drawEndDot(value: Int, color: Color) {
                val yRatio = (value.toFloat() / yMax).coerceIn(0f, 1f)
                val y = h - yRatio * h
                drawCircle(color = color, radius = 3.5.dp.toPx(), center = Offset(lastX, y))
            }
            drawEndDot(last.tcpActiveThreads, DirectColor)
            drawEndDot(last.tcpActiveRelays, CyberPrimary)
            drawEndDot(last.dnsActiveThreads, CyberSecondary)
        }

        // Top-left scale indicator
        Text(
            text = "峰值刻度: $yMax",
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
            color = labelColor,
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(horizontal = 10.dp, vertical = 2.dp)
        )
        Text(
            text = "0",
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
            color = labelColor,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(horizontal = 10.dp, vertical = 1.dp)
        )
    }
}

@Composable
private fun ChartLegendItem(
    color: Color,
    label: String
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun thresholdColor(utilization: Float, normalColor: Color): Color = when {
    utilization > 0.85f -> RejectColor
    utilization > 0.6f -> WarningColor
    else -> normalColor
}
