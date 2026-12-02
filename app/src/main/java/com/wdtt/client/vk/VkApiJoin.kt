package com.wdtt.client

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Вход в звонок VK через API, без WebView: три запроса вместо загрузки
 * страницы звонка (5–15 с на ссылку).
 *  1. api.vk.ru messages.getCallToken — токен звонков по токену аккаунта;
 *  2. OK auth.anonymLogin — сессия, session_data версии 3 с auth_token;
 *  3. OK vchat.joinConversationByLink — в ответе turn_server.
 * Проверено на аккаунте 02.12.2026. Ошибка — вызывающий идёт старым путём.
 */
object VkApiJoin {
    private const val TAG = "VkApiJoin"
    private const val API_VERSION = "5.275"
    private const val OK_APP_KEY = "CGMMEJLGDIHBABABA"
    private const val DEFAULT_OK_BASE = "https://calls.okcdn.ru/"

    private val client by lazy {
        OkHttpClient.Builder()
            .dns(AppDnsResolver.okHttpDns)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .build()
    }

    suspend fun join(context: Context, hash: String): Result<VkTurnCreds> = withContext(Dispatchers.IO) {
        val clean = stripVkUrlStatic(hash.trim())
        val started = System.currentTimeMillis()
        val result = runCatching {
            val token = VkCallLiveness.token(context.applicationContext)
                ?: error("нет токена VK")
            val ua = android.webkit.WebSettings.getDefaultUserAgent(context.applicationContext)

            val callTokenResp = post(
                "https://api.vk.ru/method/messages.getCallToken?v=$API_VERSION",
                FormBody.Builder().add("access_token", token).build(),
                ua,
            )
            apiError(callTokenResp)?.let { error("getCallToken: $it") }
            val callResp = callTokenResp.optJSONObject("response") ?: error("getCallToken: нет response")
            val callToken = callResp.optString("token").ifBlank { error("getCallToken: нет token") }
            val endpoint = okEndpoint(callResp.optString("api_base_url"))

            val sessionData = JSONObject()
                .put("version", 3)
                .put("device_id", deviceId(context, clean))
                .put("client_version", 1.1)
                .put("client_type", "SDK_JS")
                .put("auth_token", callToken)
                .toString()
            val login = post(
                endpoint,
                FormBody.Builder()
                    .add("session_data", sessionData)
                    .add("method", "auth.anonymLogin")
                    .add("format", "JSON")
                    .add("application_key", OK_APP_KEY)
                    .build(),
                ua,
            )
            apiError(login)?.let { error("anonymLogin: $it") }
            val sessionKey = login.optString("session_key").ifBlank { error("anonymLogin: нет session_key") }

            val joined = post(
                endpoint,
                FormBody.Builder()
                    .add("joinLink", clean)
                    .add("isVideo", "false")
                    .add("protocolVersion", "5")
                    .add("capabilities", "2F7F")
                    .add("method", "vchat.joinConversationByLink")
                    .add("format", "JSON")
                    .add("application_key", OK_APP_KEY)
                    .add("session_key", sessionKey)
                    .build(),
                ua,
            )
            apiError(joined)?.let { error("join: $it") }
            parseTurn(joined.optJSONObject("turn_server")) ?: error("join: нет turn_server")
        }
        val ms = System.currentTimeMillis() - started
        result.onSuccess { Log.i(TAG, "${clean.take(6)}… TURN за $ms мс (адресов ${it.urls.size})") }
            .onFailure { Log.w(TAG, "${clean.take(6)}… не вышло за $ms мс: ${it.message}") }
        result
    }

    /**
     * Постоянный device_id на пару «устройство + звонок»: при обновлении
     * кредов VK видит то же устройство, а не новое каждые 9 минут.
     */
    private fun deviceId(context: Context, hash: String): String {
        val androidId = android.provider.Settings.Secure.getString(
            context.contentResolver,
            android.provider.Settings.Secure.ANDROID_ID,
        ) ?: "unknown"
        return UUID.nameUUIDFromBytes("qwdtt:$androidId:$hash".toByteArray()).toString()
    }

    /** Хост OK из ответа VK — только известные домены звонков. */
    internal fun okEndpoint(apiBaseUrl: String): String {
        val host = runCatching { java.net.URI(apiBaseUrl).host }.getOrNull().orEmpty()
        val trusted = host.endsWith(".okcdn.ru") || host.endsWith(".ok.ru") || host == "ok.ru"
        val base = if (apiBaseUrl.startsWith("https://") && trusted) apiBaseUrl else DEFAULT_OK_BASE
        return base.trimEnd('/') + "/fb.do"
    }

    private fun post(url: String, body: FormBody, ua: String): JSONObject {
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", ua)
            .header("Origin", "https://vk.ru")
            .header("Referer", "https://vk.ru/")
            .post(body)
            .build()
        val text = client.newCall(request).execute().use { it.body?.string().orEmpty() }
        return runCatching { JSONObject(text) }.getOrElse { error("не JSON (${text.length} симв.)") }
    }

    /** Текст ошибки VK/OK без токенов: только код и сообщение. */
    private fun apiError(json: JSONObject): String? {
        val raw = json.optJSONObject("error")?.let { "${it.optInt("error_code")} ${it.optString("error_msg")}" }
            ?: if (json.has("error_code")) "${json.optInt("error_code")} ${json.optString("error_msg")}" else null
        return raw?.let { scrub(it).take(120) }
    }

    private val longToken = Regex("""[A-Za-z0-9_$-]{32,}""")

    /** OK любит возвращать присланный session_data в тексте ошибки — токены вырезаем. */
    internal fun scrub(text: String): String = longToken.replace(text, "<…>")

    internal fun parseTurn(ts: JSONObject?): VkTurnCreds? {
        ts ?: return null
        val user = ts.optString("username")
        val pass = ts.optString("credential").ifBlank { ts.optString("password") }
        val urls = buildList {
            ts.optJSONArray("urls")?.let { arr -> for (i in 0 until arr.length()) arr.optString(i).takeIf { it.isNotBlank() }?.let(::add) }
            ts.optString("url").takeIf { it.isNotBlank() }?.let(::add)
        }
        if (user.isBlank() || pass.isBlank() || urls.isEmpty()) return null
        return VkTurnCreds(user, pass, urls)
    }
}
