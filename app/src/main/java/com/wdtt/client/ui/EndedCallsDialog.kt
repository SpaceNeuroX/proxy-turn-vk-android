package com.wdtt.client.ui

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable

/** VK ответил, что часть звонков завершена: предлагаем создать новые взамен. */
@Composable
fun EndedCallsDialog(
    endedCount: Int,
    tunnelUp: Boolean,
    busy: Boolean,
    onReplace: () -> Unit,
    onDismiss: () -> Unit,
) {
    val noun = when {
        endedCount % 10 == 1 && endedCount % 100 != 11 -> "звонок"
        endedCount % 10 in 2..4 && endedCount % 100 !in 12..14 -> "звонка"
        else -> "звонков"
    }
    // «1 звонок … не работает», но «21 звонок … не работают» — сказуемое по
    // смыслу; в единственном числе только ровно один звонок.
    val one = endedCount == 1
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(if (one) "Звонок VK завершён" else "Звонки VK завершены") },
        text = {
            Text(
                if (one) {
                    "1 звонок VK больше не работает: организатор его завершил. "
                } else {
                    "$endedCount $noun VK больше не работают: организатор их завершил. "
                } + when {
                    tunnelUp && one -> "Туннель работает на остальных. Создать новый звонок взамен? " +
                        "Он заработает со следующего подключения."
                    tunnelUp -> "Туннель работает на остальных. Создать новые звонки взамен? " +
                        "Они заработают со следующего подключения."
                    one -> "Создать новый звонок взамен и подключиться?"
                    else -> "Создать новые звонки взамен и подключиться?"
                }
            )
        },
        confirmButton = {
            TextButton(onClick = onReplace, enabled = !busy) {
                Text(if (busy) "Создаём звонки…" else "Заменить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text("Не сейчас") }
        },
    )
}
