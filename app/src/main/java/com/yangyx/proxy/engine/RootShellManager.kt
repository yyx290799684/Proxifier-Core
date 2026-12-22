package com.yangyx.proxy.engine

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val output: String,
    val error: String
)

object RootShellManager {

    private val SU_CANDIDATES = listOf(
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/debug_ramdisk/su"
    )

    /**
     * Checks whether Root or KernelSU is accessible on the device.
     */
    suspend fun checkRootAccess(): Boolean = withContext(Dispatchers.IO) {
        val res = execute("id")
        res.exitCode == 0 && res.output.contains("uid=0")
    }

    /**
     * Checks if KernelSU is specifically present on the device.
     */
    suspend fun checkKernelSu(): Boolean = withContext(Dispatchers.IO) {
        val ksuDirExists = runCatching { File("/data/adb/ksu").exists() }.getOrDefault(false)
        if (ksuDirExists) return@withContext true

        val res = execute("ksu --version", timeoutSeconds = 5L)
        if (res.exitCode == 0) return@withContext true

        // Fallback: test if root access is present
        checkRootAccess()
    }

    private fun startSuProcess(): Process {
        var lastError: Exception? = null
        for (suPath in SU_CANDIDATES) {
            try {
                if (suPath.startsWith("/") && !File(suPath).exists()) continue
                return ProcessBuilder(suPath).start()
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw lastError ?: IllegalStateException("No su binary available")
    }

    /**
     * Executes shell command under root (`su`) with UTF-8 encoding, concurrent
     * stdout/stderr draining (prevents pipe deadlocks), and a bounded timeout.
     */
    suspend fun execute(cmd: String, timeoutSeconds: Long = 20L): ShellResult = withContext(Dispatchers.IO) {
        var process: Process? = null
        var stdoutThread: Thread? = null
        var stderrThread: Thread? = null

        val stdout = StringBuilder()
        val stderr = StringBuilder()
        var exitCode = -1

        try {
            process = startSuProcess()
            val proc = process

            stdoutThread = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            stdout.append(line).append('\n')
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            stderrThread = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.errorStream, Charsets.UTF_8)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            stderr.append(line).append('\n')
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            proc.outputStream.use { os ->
                os.write(cmd.toByteArray(Charsets.UTF_8))
                os.write("\nexit\n".toByteArray(Charsets.UTF_8))
                os.flush()
            }

            val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                exitCode = -2
                stderr.append("Command timed out after ${timeoutSeconds}s\n")
            } else {
                exitCode = proc.exitValue()
            }

            runCatching { stdoutThread.join(1000L) }
            runCatching { stderrThread.join(1000L) }
        } catch (e: Exception) {
            exitCode = -1
            stderr.append("Root (su) execution failed: ")
            stderr.append(e.localizedMessage ?: e.javaClass.simpleName)
        } finally {
            runCatching { process?.destroy() }
        }

        ShellResult(
            exitCode = exitCode,
            output = stdout.toString().trim(),
            error = stderr.toString().trim()
        )
    }
}
