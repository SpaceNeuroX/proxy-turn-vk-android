package com.wdtt.client.ui

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable

/** VK отключил анонимный вход в звонки: предлагаем войти через аккаунт. */
@Composable
fun VkAnonDisabledDialog(
    busy: Boolean,
    onLogin: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("VK отключил анонимный вход") },
        text = {
            Text(
                "Теперь VK пускает в звонки только с аккаунтом. Войдите в VK, " +
                    "и мы подключимся снова.\n\nЛучше отдельный аккаунт, не основной: " +
                    "за ограничения VK, например заморозку, мы не отвечаем."
            )
        },
        confirmButton = {
            TextButton(onClick = onLogin, enabled = !busy) {
                Text(if (busy) "Ожидание входа…" else "Войти в VK")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text("Позже") }
        },
    )
}
