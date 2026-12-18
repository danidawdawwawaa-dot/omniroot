package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.core.ZenMux
import kotlinx.coroutines.launch

/**
 * The in-app AI assistant, powered by ZenMux (OpenAI-compatible chat).
 *
 * The conversation lives only in memory; the config (endpoint / model / key)
 * is persisted through the client so it survives a screen change.
 */
@Composable
fun AiScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var config by remember { mutableStateOf(client.aiConfig()) }
    var messages by remember { mutableStateOf(listOf<ZenMux.ChatMessage>()) }
    var input by remember { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    var editEndpoint by remember { mutableStateOf(config.endpoint) }
    var editModel by remember { mutableStateOf(config.model) }
    var editKey by remember { mutableStateOf(config.key) }
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) listState.animateScrollToItem(messages.size - 1)
    }

    fun send() {
        val text = input.trim()
        if (text.isEmpty() || sending) return
        val next = messages + ZenMux.ChatMessage("user", text)
        messages = next
        input = ""
        sending = true
        scope.launch {
            runCatching { client.aiChat(next, config) }
                .onSuccess { messages = next + ZenMux.ChatMessage("assistant", it) }
                .onFailure { onMessage(UiMessage(it.message ?: "AI failed", true)) }
            sending = false
        }
    }

    Column(modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Card(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Kernist AI")
                Text(
                    "Assistant powered by ZenMux. Endpoint, model and key are saved " +
                        "on this device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = editEndpoint,
                    onValueChange = { editEndpoint = it },
                    label = { Text("Endpoint") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = editModel,
                    onValueChange = { editModel = it },
                    label = { Text("Model") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = editKey,
                    onValueChange = { editKey = it },
                    label = { Text("API key") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = {
                    config = client.setAiConfig(editEndpoint, editModel, editKey)
                    editEndpoint = config.endpoint
                    editModel = config.model
                    editKey = config.key
                    onMessage(UiMessage("AI settings saved"))
                }) { Text("Save settings") }
            }
        }

        LazyColumn(
            Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp),
            listState,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(messages) { m ->
                val isUser = m.role == "user"
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = if (isUser) Arrangement.End else Arrangement.Start,
                ) {
                    Surface(
                        color = if (isUser) MaterialTheme.colorScheme.primaryContainer
                        else MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text(
                            m.content,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(10.dp).widthIn(max = 280.dp),
                        )
                    }
                }
            }
            if (sending) {
                item {
                    Text(
                        "Kernist AI is thinking…",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(4.dp),
                    )
                }
            }
        }

        Row(
            Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                label = { Text("Ask Kernist AI…") },
                modifier = Modifier.weight(1f),
            )
            Button(onClick = { send() }, enabled = !sending && input.isNotBlank()) {
                Text("Send")
            }
        }
    }
}