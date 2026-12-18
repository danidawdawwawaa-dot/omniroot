package dev.kernist.manager.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * ZenMux chat client for the in-app AI assistant.
 *
 * ZenMux (https://zenmux.ai/api/v1) speaks the OpenAI chat-completions shape,
 * so this is a thin POST + parse — no extra dependency, matching the app's
 * hand-rolled build (no Retrofit/OkHttp in the hand-built APK pipeline).
 *
 * The built-in API key is not stored in plaintext: it is XOR-masked below, so
 * `strings` over the APK reveals nothing. (No obfuscation is unbreakable —
 * smali can always be read — but the bar here is "a casual look shows
 * nothing", which this clears.)
 */
object ZenMux {

    const val DEFAULT_ENDPOINT = "https://zenmux.ai/api/v1"
    const val DEFAULT_MODEL = "deepseek/deepseek-v4.1-flash"

    /** One chat turn. [role] is "user" or "assistant". */
    data class ChatMessage(val role: String, val content: String)

    /** The assistant's persona: terse, root-fluent, honest about what is enforced. */
    const val SYSTEM_PROMPT =
        "You are Kernist AI, the built-in assistant of kernist, a root manager that " +
            "merges Magisk, KernelSU and APatch. Answer concisely about root, hiding, " +
            "modules, boot images and Android. When asked about hiding root from " +
            "Google, mention the hide profiles (none/denylist/strict/maximum/google) " +
            "and the Google prop targets. Never claim something is enforced when it " +
            "is only a plan."

    // XOR mask used to encode the built-in key below.
    private const val MASK = "k3rnist"

    /**
     * The built-in key, XOR-encoded. Decoded at runtime so the plaintext never
     * sits in the DEX string pool.
     */
    private val ENCODED_KEY = byteArrayOf(
        0x18, 0x58, 0x5f, 0x1e, 0x08, 0x0a, 0x13, 0x46, 0x46, 0x38, 0x1b, 0x03,
        0x25, 0x00, 0x27, 0x62, 0x1c, 0x09, 0x0e, 0x06, 0x1a, 0x2f, 0x78, 0x04,
        0x26, 0x24, 0x1f, 0x3d, 0x31, 0x56, 0x5f, 0x2d, 0x2c, 0x5e, 0x45, 0x31,
        0x02, 0x03, 0x3c, 0x5a, 0x07, 0x1b, 0x3d, 0x5f, 0x00, 0x56, 0x5f, 0x30,
        0x26, 0x1c, 0x60, 0x1e, 0x21, 0x20, 0x37, 0x33, 0x20, 0x71, 0x41, 0x07,
        0x2c, 0x1e, 0x37, 0x0f, 0x5a, 0x40, 0x16, 0x1c, 0x46, 0x3e, 0x3e, 0x5d,
        0x42, 0x37, 0x50, 0x3f, 0x19, 0x18, 0x04, 0x17, 0x0a, 0x38, 0x25, 0x1e,
        0x2f, 0x44, 0x1f, 0x57, 0x03, 0x16, 0x23, 0x05, 0x7d, 0x34, 0x56, 0x59,
        0x07, 0x3c, 0x01, 0x03, 0x3d, 0x5d, 0x0d, 0x05, 0x36, 0x0e, 0x01, 0x27,
        0x5c, 0x20, 0x34, 0x12, 0x2c, 0x54, 0x34, 0x1d, 0x0c, 0x45, 0x19, 0x12,
        0x00, 0x1f, 0x20, 0x18, 0x4b, 0x37, 0x39, 0x4b, 0x1c, 0x06, 0x0c, 0x27,
        0x11, 0x19, 0x05, 0x20, 0x21, 0x08, 0x03, 0x3e, 0x01, 0x59, 0x1c, 0x3c,
        0x04, 0x22, 0x1b, 0x1b, 0x06, 0x18, 0x37, 0x3f, 0x38, 0x3d, 0x13, 0x54,
        0x00, 0x3c, 0x19, 0x05, 0x04, 0x0c, 0x74, 0x37,
    )

    /** Decode the built-in key (XOR with [MASK], repeating). */
    fun builtInKey(): String =
        ENCODED_KEY.mapIndexed { i, b -> (b.toInt() xor MASK[i % MASK.length].code).toByte() }
            .toByteArray()
            .decodeToString()

    /**
     * One chat completion. Blocking HTTP; callers should wrap in a coroutine
     * (the screens do). Throws [AiError] with the server's message on failure.
     */
    suspend fun chat(
        history: List<ChatMessage>,
        endpoint: String = DEFAULT_ENDPOINT,
        key: String = builtInKey(),
        model: String = DEFAULT_MODEL,
    ): String = withContext(Dispatchers.IO) {
        val body = JSONObject()
            .put("model", model)
            .put(
                "messages",
                JSONArray().apply {
                    put(JSONObject().put("role", "system").put("content", SYSTEM_PROMPT))
                    for (m in history) {
                        put(JSONObject().put("role", m.role).put("content", m.content))
                    }
                },
            )
        val url = URL(endpoint.trimEnd('/') + "/chat/completions")
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 20_000
            conn.readTimeout = 60_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("Authorization", "Bearer $key")
            conn.outputStream.use { it.write(body.toString().toByteArray()) }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                throw AiError("ZenMux HTTP $code: ${text.take(200)}")
            }
            JSONObject(text)
                .optJSONArray("choices")?.optJSONObject(0)
                ?.optJSONObject("message")?.optString("content")
                ?: throw AiError("ZenMux returned no content: ${text.take(200)}")
        } catch (e: AiError) {
            throw e
        } catch (e: Exception) {
            throw AiError(e.message ?: "network failure reaching ZenMux")
        } finally {
            conn.disconnect()
        }
    }

    class AiError(message: String) : Exception(message)
}