package com.wdtt.client

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Быстрая проверка, жив ли звонок, одним запросом к API VK с токеном аккаунта.
 * Тихий вход в мёртвый звонок ждёт таймаут 22 с; этот запрос — доли секунды.
 * Unknown — не смогли понять (нет токена, сеть, незнакомый ответ): тогда
 * вызывающий идёт обычным путём через WebView.
 */
object VkCallLiveness {
    private const val TAG = "VkLiveness"
    private const val API_VERSION = "5.199"
    private const val TOKEN_TTL_MS = 30 * 60_000L
    private const val TOKEN_RETRY_MS = 5 * 60_000L
    private const val WEB_APP_ID = "6287487"

    sealed class State {
        object Alive : State() {
            override fun toString() = "Alive"
        }
        data class Ended(val reason: String) : State()
        data class Unknown(val reason: String) : State()
    }

    @Volatile private var cachedToken: String? = null
    @Volatile private var cachedTokenAt = 0L
    @Volatile private var tokenFailedAt = 0L

    /** Звонки, про которые VK прямо ответил «завершён» за эту сессию приложения. */
    private val ended = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    fun isConfirmedEnded(hash: String): Boolean = stripVkUrlStatic(hash.trim()) in ended

    fun forget(hashes: Collection<String>) {
        hashes.forEach { ended.remove(stripVkUrlStatic(it.trim())) }
    }

    private val client by lazy {
        OkHttpClient.Builder()
            .dns(AppDnsResolver.okHttpDns)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .build()
    }

    fun resetToken() {
        cachedToken = null
        cachedTokenAt = 0L
        tokenFailedAt = 0L
    }

    /** Токен VK API без окон; null — не вышло (тогда остаётся старый путь). */
    internal suspend fun token(context: Context): String? = withContext(Dispatchers.IO) { cachedOrFreshToken(context) }

    private fun cachedOrFreshToken(context: Context): String? {
        val now = System.currentTimeMillis()
        cachedToken?.let { if (now - cachedTokenAt < TOKEN_TTL_MS) return it }
        // Не вышло недавно — не ждём таймаут на каждом звонке.
        if (now - tokenFailedAt < TOKEN_RETRY_MS) return null
        val fresh = runCatching { webToken(context) }
            .onFailure { Log.w(TAG, "web_token: ${it.javaClass.simpleName}") }
            .getOrNull()
        Log.i(TAG, "token ${if (fresh != null) "получен" else "не получен"} за ${System.currentTimeMillis() - now} мс")
        if (fresh != null) {
            cachedToken = fresh
            cachedTokenAt = System.currentTimeMillis()
        } else {
            tokenFailedAt = System.currentTimeMillis()
        }
        return fresh
    }

    /**
     * Токен веб-версии VK: так его получает сам vk.com — POST на
     * login.vk.com/?act=web_token с куками сессии. Без окон и редиректов.
     */
    private fun webToken(context: Context): String? {
        val ua = android.webkit.WebSettings.getDefaultUserAgent(context)
        val cm = android.webkit.CookieManager.getInstance()
        // Сессия бывает на vk.ru (новый вход) или vk.com (старый). Куки —
        // ровно те, что браузер отправил бы на login.<домен>.
        for (domain in listOf("vk.ru", "vk.com")) {
            val cookies = cm.getCookie("https://login.$domain/").orEmpty()
            if (cookies.isBlank()) continue
            val form = okhttp3.FormBody.Builder()
                .add("version", "1")
                .add("app_id", WEB_APP_ID)
                .add("access_token", "")
                .build()
            val request = Request.Builder()
                .url("https://login.$domain/?act=web_token")
                .header("Cookie", cookies)
                .header("User-Agent", ua)
                .header("Origin", "https://$domain")
                .header("Referer", "https://$domain/")
                .post(form)
                .build()
            val body = client.newCall(request).execute().use { it.body?.string().orEmpty() }
            val json = runCatching { JSONObject(body) }.getOrNull()
            val data = json?.optJSONObject("data")
            val token = data?.optString("access_token")?.takeIf { it.isNotBlank() }
            Log.i(
                TAG,
                "web_token $domain type=${json?.optString("type")} " +
                    "err=${json?.optString("error_info")?.take(80)} code=${json?.optString("error_code")} ok=${token != null}"
            )
            if (token != null) return token
        }
        return null
    }

    suspend fun check(context: Context, hash: String): State = withContext(Dispatchers.IO) {
        val clean = stripVkUrlStatic(hash.trim())
        if (!VkAuthWebViewManager.hasVkSessionCookie()) return@withContext remember(clean, State.Unknown("нет сессии VK"))
        val token = cachedOrFreshToken(context.applicationContext)
            ?: return@withContext remember(clean, State.Unknown("нет токена VK"))
        val body = try {
            request(token, clean)
        } catch (e: Exception) {
            return@withContext remember(clean, State.Unknown("сеть: ${e.javaClass.simpleName}"))
        }
        val state = classify(body)
        if (state is State.Unknown && state.reason.startsWith("token")) {
            // Токен протух — один раз берём новый.
            cachedToken = null
            val again = cachedOrFreshToken(context.applicationContext) ?: return@withContext state
            val retry = runCatching { classify(request(again, clean)) }.getOrElse { State.Unknown("сеть") }
            return@withContext remember(clean, retry)
        }
        remember(clean, state)
    }

    private fun remember(clean: String, state: State): State {
        when (state) {
            is State.Ended -> ended.add(clean)
            is State.Alive -> ended.remove(clean)
            else -> Unit
        }
        Log.i(TAG, "${clean.take(6)}… → $state")
        return state
    }

    private fun request(token: String, clean: String): String {
        val url = HttpUrl.Builder()
            .scheme("https")
            .host("api.vk.ru")
            .addPathSegments("method/messages.getCallPreview")
            .addQueryParameter("access_token", token)
            .addQueryParameter("v", API_VERSION)
            .addQueryParameter("link", "https://vk.com/call/join/$clean")
            .build()
        return client.newCall(Request.Builder().url(url).get().build()).execute().use {
            it.body?.string().orEmpty()
        }
    }

    /** Разбор ответа; вынесен отдельно ради юнит-тестов. */
    internal fun classify(body: String): State {
        if (body.isBlank()) return State.Unknown("пустой ответ")
        val json = runCatching { JSONObject(body) }.getOrNull() ?: return State.Unknown("не JSON")
        json.optJSONObject("error")?.let { err ->
            val code = err.optInt("error_code")
            val msg = err.optString("error_msg")
            return when {
                code == 5 -> State.Unknown("token: $msg")
                code == 951 || code == 954 || code in 9000..9004 ||
                    msg.contains("not found", true) || msg.contains("finished", true) ||
                    msg.contains("ended", true) -> State.Ended(msg.ifBlank { "код $code" })
                else -> State.Unknown("VK $code: $msg")
            }
        }
        val resp = json.optJSONObject("response") ?: return State.Unknown("нет response")
        return State.Alive
    }
}
