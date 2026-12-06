package com.wdtt.client

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class VkAccount(val id: Long, val name: String)

object VkAccountInfo {
    private const val API_VERSION = "5.199"

    private val client by lazy {
        OkHttpClient.Builder()
            .dns(AppDnsResolver.okHttpDns)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .build()
    }

    suspend fun current(context: Context): VkAccount? = withContext(Dispatchers.IO) {
        if (!VkAuthWebViewManager.hasVkSessionCookie()) return@withContext null
        val token = VkCallLiveness.token(context.applicationContext) ?: return@withContext null
        runCatching { request(token) }.getOrNull()?.let(::parse)
    }

    private fun request(token: String): String {
        val url = HttpUrl.Builder()
            .scheme("https")
            .host("api.vk.ru")
            .addPathSegments("method/users.get")
            .addQueryParameter("access_token", token)
            .addQueryParameter("v", API_VERSION)
            .build()
        return client.newCall(Request.Builder().url(url).get().build()).execute().use {
            it.body?.string().orEmpty()
        }
    }

    internal fun parse(body: String): VkAccount? {
        val user = runCatching { JSONObject(body) }.getOrNull()
            ?.optJSONArray("response")
            ?.optJSONObject(0)
            ?: return null
        val id = user.optLong("id")
        if (id <= 0) return null
        val name = listOf(user.optString("first_name"), user.optString("last_name"))
            .filter { it.isNotBlank() }
            .joinToString(" ")
        return VkAccount(id, name)
    }
}
