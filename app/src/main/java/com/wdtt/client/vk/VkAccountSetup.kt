package com.wdtt.client

import android.content.Context

/** Включает режим «Вход через аккаунт VK» и, если сессии ещё нет, открывает вход. */
object VkAccountSetup {
    suspend fun enableAndLogin(context: Context): Result<Unit> {
        SettingsStore(context.applicationContext).saveVkAuthMode("account")
        if (VkAuthWebViewManager.hasVkSessionCookie()) return Result.success(Unit)
        return VkAuthWebViewManager.loginOnly(context)
    }
}
