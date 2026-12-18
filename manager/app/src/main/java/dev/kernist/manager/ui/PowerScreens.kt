package dev.kernist.manager.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.core.Secure
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The per-boot superkey (ADR-004).
 *
 * This screen is a *demonstration* of the real thing rather than a settings page:
 * the point of an ephemeral key is that it authorises a request body, so the
 * honest UI is "sign this, then try to verify a different body and watch it
 * fail". A screen that only showed a boolean would not prove anything.
 */
@Composable
fun SuperkeyScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var info by remember { mutableStateOf<KernistClient.SuperkeyInfo?>(null) }
    var body by remember { mutableStateOf("grant:com.example.app:10123") }
    var signature by remember { mutableStateOf("") }
    var checkBody by remember { mutableStateOf("grant:com.evil.app:10123") }
    var verdict by remember { mutableStateOf<Boolean?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { info = client.superkeyInfo() }
            .onFailure { onMessage(UiMessage(it.message ?: "superkey unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Per-boot secret")
                Text(
                    "APatch's superkey, done the way it should be: a secret generated " +
                        "once per boot, held in memory, never typed and never written " +
                        "to anything a backup can read. Reaching the daemon socket is " +
                        "not enough to authorise a privileged request — you also need " +
                        "this.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val i = info
                if (i == null) {
                    Text(
                        "Reading the key state…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    DetailRow("Algorithm", i.algorithm, mono = true)
                    DetailRow("Key size", "${i.bytes} bytes", mono = true)
                    DetailRow("Key id", i.keyId, mono = true)
                    DetailRow("Lives in", i.location, mono = true)
                    DetailRow("Rotates", i.rotates)
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Chip(
                            if (i.persisted) "persisted" else "not persisted",
                            color = if (i.persisted) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.tertiary
                            },
                        )
                        Chip("hmac-sha256")
                    }
                }
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            busy = true
                            runCatching { info = client.superkeyRotate() }
                                .onSuccess {
                                    signature = ""
                                    verdict = null
                                    onMessage(UiMessage("Key rotated — old signatures are dead"))
                                }
                                .onFailure { onMessage(UiMessage(it.message ?: "rotate failed", true)) }
                            busy = false
                        }
                    },
                    enabled = !busy,
                ) { Text("Rotate now") }
                Text(
                    "Rotating is what the next boot does anyway. Every signature made " +
                        "before a rotation stops verifying.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Sign a request")
                OutlinedTextField(
                    value = body,
                    onValueChange = { body = it },
                    label = { Text("Request body") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        scope.launch {
                            busy = true
                            runCatching {
                                signature = client.superkeySign(body)
                                verdict = null
                            }.onFailure { onMessage(UiMessage(it.message ?: "sign failed", true)) }
                            busy = false
                        }
                    },
                    enabled = !busy && body.isNotBlank(),
                ) { Text("Sign") }
                if (signature.isNotBlank()) {
                    Text("Signature", style = MaterialTheme.typography.labelMedium)
                    Text(
                        signature,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Verify")
                Text(
                    "Change the request body but keep the signature. A signature that " +
                        "still verified would mean the key authorises nothing.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = checkBody,
                    onValueChange = { checkBody = it },
                    label = { Text("Body to check against the signature") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                busy = true
                                runCatching { verdict = client.superkeyVerify(checkBody, signature) }
                                    .onFailure { onMessage(UiMessage(it.message ?: "verify failed", true)) }
                                busy = false
                            }
                        },
                        enabled = !busy && signature.isNotBlank(),
                    ) { Text("Check") }
                    OutlinedButton(
                        onClick = {
                            checkBody = body
                            verdict = null
                        },
                        enabled = signature.isNotBlank(),
                    ) { Text("Use the signed body") }
                }
                val v = verdict
                if (v != null) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            if (v) OmniIcons.Ok else OmniIcons.Fail,
                            contentDescription = null,
                            tint = if (v) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.error,
                        )
                        Text(
                            if (v) "Valid — this body is authorised" else "Rejected — signature does not match",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            }
        }
    }
}

/**
 * Hiding, as one policy evaluated in one place.
 *
 * KernelSU's denylist semantics are the default because users already understand
 * them, but the checklist is per-vector on purpose: a profile that covers three
 * of six vectors should look incomplete, not "hidden".
 */
@Composable
fun HidingScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.HidePlan?>(null) }
    var vectors by remember { mutableStateOf<List<Pair<String, Boolean>>>(emptyList()) }
    var denied by remember { mutableStateOf<List<String>>(emptyList()) }
    var newPkg by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    suspend fun reload() {
        runCatching {
            plan = client.hideStatus()
            vectors = client.hideVectors()
            denied = client.deniedPackages()
        }.onFailure { onMessage(UiMessage(it.message ?: "hiding unavailable", true)) }
    }

    LaunchedEffect(Unit) {
        reload()
        // The package list is a UI concern, so it is read here rather than from
        // the daemon: the app already holds QUERY_ALL_PACKAGES, and the daemon
        // should not need a PackageManager to know what is installed.
        apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            runCatching {
                pm.getInstalledPackages(0)
                    .mapNotNull { pi ->
                        val ai = pi.applicationInfo ?: return@mapNotNull null
                        if (pi.packageName == context.packageName) return@mapNotNull null
                        pm.getApplicationLabel(ai).toString() to pi.packageName
                    }
                    .sortedBy { (label, _) -> label.lowercase() }
            }.getOrDefault(emptyList())
        }
    }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Profile")
                Text(
                    "magiskhide, Zygisk DenyList and KernelSU's umount all hide a " +
                        "different subset. Here the vectors are one checklist, applied " +
                        "together, so no layer leaks what another covered.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val current = plan?.profile ?: Secure.DEFAULT_HIDE_PROFILE
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    for (p in Secure.HIDE_PROFILES.keys) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = current == p,
                                onClick = {
                                    scope.launch {
                                        busy = true
                                        runCatching { client.setHideProfile(p) }
                                            .onSuccess {
                                                onMessage(UiMessage("Hiding profile: $p"))
                                                reload()
                                            }
                                            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                        busy = false
                                    }
                                },
                                enabled = !busy,
                            )
                            Column {
                                Text(p, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    "${Secure.HIDE_PROFILES[p]?.size ?: 0} of ${Secure.HIDE_VECTORS.size} vectors",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Google bypass")
                Text(
                    "What Google Play Services and Play Integrity actually read before " +
                        "deciding a device is rooted. The google profile hides all six " +
                        "vectors and targets these exact property values.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for ((prop, value) in Secure.GOOGLE_CHECKS) {
                    DetailRow(prop, value, mono = true)
                }
                Text(
                    "su paths and manager packages are hidden through the denylist " +
                        "vectors, not props — deny the apps Google checks.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("What is actually covered")
                for ((name, covered) in vectors) {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            if (covered) OmniIcons.Ok else OmniIcons.Warn,
                            contentDescription = null,
                            tint = if (covered) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 2.dp),
                        )
                        Column {
                            Text(
                                name,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(
                                Secure.HIDE_VECTORS[name] ?: "",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                val p = plan
                if (p != null) {
                    Text(
                        if (p.enforcing) {
                            "Enforcing on ${p.denied.size} app(s)."
                        } else {
                            "Nothing is denied yet, so nothing is hidden — a profile " +
                                "without targets is a setting, not enforcement."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (p.enforcing) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.tertiary,
                    )
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Denylist (${denied.size})")
                Text(
                    "Denied apps see a clean device. Pick from what is installed, " +
                        "or type a package the app cannot see.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = filter,
                    onValueChange = { filter = it },
                    label = { Text("Find an app") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                val pickable = apps
                    .filter { (_, pkg) -> pkg !in denied }
                    .filter {
                        filter.isBlank() ||
                            it.first.contains(filter, true) ||
                            it.second.contains(filter, true)
                    }
                if (pickable.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        for ((label, pkg) in pickable.take(if (filter.isBlank()) 5 else 25)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(label, style = MaterialTheme.typography.bodyMedium)
                                    Text(
                                        pkg,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                TextButton(
                                    onClick = {
                                        scope.launch {
                                            busy = true
                                            runCatching { client.deny(pkg, true) }
                                                .onSuccess { reload() }
                                                .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                            busy = false
                                        }
                                    },
                                    enabled = !busy,
                                ) { Text("Deny") }
                            }
                        }
                    }
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = newPkg,
                        onValueChange = { newPkg = it },
                        label = { Text("Package name") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            scope.launch {
                                busy = true
                                runCatching { client.deny(newPkg.trim(), true) }
                                    .onSuccess {
                                        newPkg = ""
                                        reload()
                                    }
                                    .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                busy = false
                            }
                        },
                        enabled = !busy && newPkg.isNotBlank(),
                    ) { Text("Deny") }
                }
                if (denied.isEmpty()) {
                    EmptyState(
                        "No apps denied",
                        "Add a package to see this device as clean to it.",
                        OmniIcons.Apps,
                    )
                } else {
                    for (pkg in denied) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                pkg,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(
                                onClick = {
                                    scope.launch {
                                        runCatching { client.deny(pkg, false) }
                                            .onSuccess { reload() }
                                            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                    }
                                },
                            ) { Text("Allow") }
                        }
                    }
                }
            }
        }
    }
}

/**
 * What an app can measure about this device, and which persona it claims.
 *
 * This is the counterweight to the Hiding screen. Hiding answers "what do we
 * suppress"; this answers "what can still be seen", and the audit runs for real
 * against this device rather than showing a badge. A screen that reported
 * "clean" after failing to read a vector would repeat exactly the lie that an
 * empty denylist used to tell.
 */
@Composable
fun IdentityScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.IdentityPlan?>(null) }
    var audit by remember { mutableStateOf<KernistClient.IdentityAudit?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching {
            val (p, a) = client.identityStatus()
            plan = p
            audit = a
        }.onFailure { onMessage(UiMessage(it.message ?: "identity unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Audit")
                Text(
                    "Run against this device right now, unprivileged. This is what a " +
                        "root-aware app can see about it — the same probes, not a badge.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val a = audit
                if (a == null) {
                    Text("measuring…", style = MaterialTheme.typography.bodySmall)
                } else {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            if (a.clean) OmniIcons.Ok else OmniIcons.Warn,
                            contentDescription = null,
                            tint = if (a.clean) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.error,
                        )
                        Text(
                            a.verdict,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    Text(
                        "${a.measured} of ${a.total} vectors measured" +
                            if (a.unmeasured.isEmpty()) ""
                            else " — unmeasured: ${a.unmeasured.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    for (v in a.vectors) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                when {
                                    v.exposed -> OmniIcons.Warn
                                    v.vector in a.unmeasured -> OmniIcons.Lock
                                    else -> OmniIcons.Ok
                                },
                                contentDescription = null,
                                tint = when {
                                    v.exposed -> MaterialTheme.colorScheme.error
                                    v.vector in a.unmeasured -> MaterialTheme.colorScheme.tertiary
                                    else -> MaterialTheme.colorScheme.primary
                                },
                                modifier = Modifier.padding(top = 2.dp),
                            )
                            Column {
                                Text(
                                    v.vector,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FontFamily.Monospace,
                                )
                                Text(
                                    v.detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    Button(
                        onClick = {
                            scope.launch {
                                busy = true
                                reload()
                                busy = false
                            }
                        },
                        enabled = !busy,
                    ) { Text("Re-run audit") }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Persona")
                val p = plan
                if (p != null) {
                    // Said first, and plainly, because it is the truth: the
                    // persona is recorded intent. Nothing masks the device yet.
                    Text(
                        "Not enforced on this build. ${p.why}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary,
                    )
                }
                Text(
                    "A persona is what the device claims when an app runs one of the " +
                        "probes above. \"Stock retail\" claims nothing.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for ((id, label) in Secure.IDENTITY_LABELS) {
                    val covers = Secure.IDENTITIES[id]?.size ?: 0
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = plan?.identity == id,
                            onClick = {
                                scope.launch {
                                    busy = true
                                    runCatching { client.setIdentity(id) }
                                        .onSuccess {
                                            onMessage(UiMessage("Persona: $label"))
                                            reload()
                                        }
                                        .onFailure {
                                            onMessage(UiMessage(it.message ?: "failed", true))
                                        }
                                    busy = false
                                }
                            },
                            enabled = !busy,
                        )
                        Column {
                            Text(label, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "$covers of ${Secure.IDENTITY_VECTORS.size} vectors claimed",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Manager packages")
                Text(
                    "The package names an app checks for. Enumerated from " +
                        "PackageManager at grant time, not stored as a string list " +
                        "somewhere else.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for ((pkg, label) in Secure.MANAGER_PACKAGES) {
                    DetailRow(pkg, label, mono = true)
                }
            }
        }
    }
}

/**
 * Boot image patcher.
 *
 * The flow is deliberately inspect → plan → patch → verify, with the output a
 * separate file. Flashing a boot image is the one operation that can leave a
 * device unbootable, so nothing here writes over the input.
 */
@Composable
fun BootImageScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var staged by remember { mutableStateOf<List<KernistClient.StagedImage>>(emptyList()) }
    var info by remember { mutableStateOf<KernistClient.BootImageInfo?>(null) }
    var plan by remember { mutableStateOf<KernistClient.BootPatchPlan?>(null) }
    var result by remember { mutableStateOf<KernistClient.BootPatchResult?>(null) }
    var verify by remember { mutableStateOf<KernistClient.BootVerify?>(null) }
    var selected by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    suspend fun reload() {
        runCatching { staged = client.stagedImages() }
            .onFailure { onMessage(UiMessage(it.message ?: "cannot list images", true)) }
    }

    /**
     * Pick a boot image from anywhere the system can read.
     *
     * Copying it into the app's private storage is not optional: the picker hands
     * back a `content://` URI that is only valid for as long as the grant lasts,
     * and the patcher needs random access to the whole file afterwards.
     */
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            runCatching {
                val name = withContext(Dispatchers.IO) {
                    val resolver = context.contentResolver
                    val display = resolver.query(uri, null, null, null, null)?.use { c ->
                        val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
                    }
                    val safe = (display ?: "boot.img").replace(Regex("[^A-Za-z0-9._-]"), "_")
                    val input = resolver.openInputStream(uri)
                        ?: throw java.io.IOException("cannot open the picked file")
                    client.stageImage(input, safe)
                    safe
                }
                reload()
                onMessage(UiMessage("Staged $name"))
            }.onFailure { onMessage(UiMessage(it.message ?: "could not import", true)) }
            busy = false
        }
    }

    LaunchedEffect(Unit) { reload() }

    fun inspect(path: String) {
        scope.launch {
            busy = true
            selected = path
            plan = null
            result = null
            verify = null
            runCatching { info = client.bootImageInspect(path) }
                .onFailure { onMessage(UiMessage(it.message ?: "inspect failed", true)) }
            busy = false
        }
    }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Boot images")
                Text(
                    "Drop a boot.img into the app's boot-images folder (or stage it " +
                        "with adb) and inspect it here. Patch never writes over the " +
                        "original — the output is a new file you flash yourself.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            picker.launch(
                                arrayOf(
                                    "application/octet-stream",
                                    "application/x-raw-disk-image",
                                    "*/*",
                                ),
                            )
                        },
                        enabled = !busy,
                    ) { Text("Import boot image") }
                    TextButton(onClick = { scope.launch { reload() } }) { Text("Refresh") }
                }
                if (staged.isEmpty()) {
                    EmptyState(
                        "No images staged",
                        "Import one with the button above — it is copied into app " +
                            "storage (" + client.stagingDirLabel() + ") so the " +
                            "patcher can read it.",
                        OmniIcons.Build,
                    )
                } else {
                    for (s in staged) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(s.name, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    "${s.size} bytes",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(
                                onClick = { inspect(s.path) },
                                enabled = !busy,
                            ) { Text(if (selected == s.path) "Inspected" else "Inspect") }
                        }
                    }
                }
            }
        }

        val i = info
        if (i != null) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SectionHeader("Image")
                    if (!i.ok) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                OmniIcons.Fail,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                            )
                            Text(
                                i.reason ?: "not a boot image",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    } else {
                        DetailRow("Header", "v${i.headerVersion}")
                        DetailRow("Page size", "${i.pageSize}", mono = true)
                        DetailRow("Kernel", i.kernelKind, mono = true)
                        DetailRow("Ramdisk", i.ramdiskKind, mono = true)
                        DetailRow("Checksum", if (i.checksumOk) "valid" else "mismatch")
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Chip(
                                if (i.repackable) "patchable" else "needs magiskboot",
                                color = if (i.repackable) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.tertiary,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        busy = true
                                        runCatching { plan = client.bootImagePlan(i.path) }
                                            .onFailure { onMessage(UiMessage(it.message ?: "plan failed", true)) }
                                        busy = false
                                    }
                                },
                                enabled = !busy,
                            ) { Text("Plan") }
                            Button(
                                onClick = {
                                    scope.launch {
                                        busy = true
                                        runCatching { client.bootImagePatch(i.path) }
                                            .onSuccess { patch ->
                                                result = patch
                                                val v = runCatching {
                                                    client.bootImageVerify(patch.out)
                                                }.getOrNull()
                                                verify = v
                                                onMessage(
                                                    UiMessage(
                                                        if (v?.ok == true) "Patched and verified"
                                                        else "Patched, but verification found no hooks",
                                                        v?.ok != true,
                                                    ),
                                                )
                                            }
                                            .onFailure { onMessage(UiMessage(it.message ?: "patch failed", true)) }
                                        busy = false
                                    }
                                },
                                enabled = !busy && i.repackable,
                            ) { Text("Patch") }
                        }
                    }
                }
            }
        }

        val p = plan
        if (p != null) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionHeader("Plan")
                    if (!p.ok) {
                        Text(
                            p.refuse ?: "cannot patch this image",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    } else {
                        DetailRow("Backend", p.backend, mono = true)
                        DetailRow("Add", if (p.add.isEmpty()) "—" else p.add.joinToString(", "), mono = true)
                        DetailRow(
                            "Replace",
                            if (p.replace.isEmpty()) "—" else p.replace.joinToString(", "),
                            mono = true,
                        )
                    }
                }
            }
        }

        val r = result
        if (r != null) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionHeader("Result")
                    DetailRow("Output", r.out.substringAfterLast('/'), mono = true)
                    DetailRow("Size", "${r.outSize} bytes", mono = true)
                    DetailRow("SHA-256", r.sha256.take(24) + "…", mono = true)
                    DetailRow("Hooks", r.hookEntries.size.toString())
                    val v = verify
                    if (v != null) {
                        DetailRow("Verified", if (v.ok) "yes" else (v.reason ?: "no"))
                        DetailRow("Checksum", if (v.checksumOk) "valid" else "mismatch")
                    }
                    Text(
                        "Flash the output from a computer you can recover with:\n" +
                            "fastboot flash boot <file>\n" +
                            "Keep the unpatched original — it is your way back.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
