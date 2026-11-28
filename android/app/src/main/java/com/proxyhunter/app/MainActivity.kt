package com.proxyhunter.app

import android.app.Activity
import android.app.AlertDialog
import android.content.*
import android.net.Uri
import android.os.Bundle
import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.*
import java.io.*
import java.util.concurrent.Executors
import kotlin.concurrent.thread

private data class Entry(val kind: String, val value: String, val label: String, val ms: Long)

class MainActivity : Activity() {
    private val pool = Executors.newFixedThreadPool(64)
    private val entries = mutableListOf<Entry>()
    private lateinit var output: LinearLayout
    private lateinit var status: TextView
    private lateinit var scan: Button
    private lateinit var copyAll: Button
    private val prefs by lazy { getSharedPreferences("proxyhunter", MODE_PRIVATE) }
    @Volatile private var scanning = false

    private val sources = linkedMapOf(
        "MTProto" to listOf(
            "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
            "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt"),
        "SOCKS5" to listOf(
            "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
        "HTTP" to listOf(
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
        "V2Ray" to (1..12).map { "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub$it.txt" }
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 24, 20, 16)
            setBackgroundColor(Color.rgb(15, 23, 42))
        }
        val title = TextView(this).apply {
            text = "PROXYHUNTER"
            textSize = 25f; setTextColor(Color.WHITE); setTypeface(null, 1)
        }
        val subtitle = TextView(this).apply {
            text = "Proxy Scanner  •  Profile Manager  •  VPN Client Bridge"
            textSize = 12f; setTextColor(Color.rgb(148, 163, 184)); setPadding(0, 4, 0, 12)
        }
        status = TextView(this).apply {
            text = "Ready — disable other VPNs for accurate latency tests"
            textSize = 12f; setTextColor(Color.rgb(147, 197, 253)); setPadding(0, 6, 0, 10)
        }
        scan = makeButton("SCAN ALL PROXIES") { startScan() }
        copyAll = makeButton("COPY ALL RESULTS") { copyResults() }
        val saved = makeButton("SAVED PROFILES") { showSaved() }
        val scroll = ScrollView(this)
        output = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(output)
        val note = TextView(this).apply {
            text = "V2Ray tunnel connections are handed off to a compatible VPN client (v2rayNG / Hiddify). TCP reachability is not a real VPN test. Public proxies are untrusted."
            textSize = 10f; setTextColor(Color.LTGRAY); setPadding(0, 10, 0, 0)
        }
        root.addView(title); root.addView(subtitle); root.addView(status)
        root.addView(scan); root.addView(copyAll); root.addView(saved)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f)); root.addView(note)
        setContentView(root)
        render()
    }

    private fun makeButton(label: String, action: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; setOnClickListener { action() }
    }

    private fun startScan() {
        if (scanning) return
        scanning = true; scan.isEnabled = false; entries.clear(); render()
        thread {
            try {
                for ((kind, urls) in sources) {
                    updateStatus("Downloading $kind sources…")
                    val candidates = linkedSetOf<String>()
                    urls.forEach { url -> try { candidates.addAll(download(url)) } catch (_: Exception) {} }
                    updateStatus("Testing $kind: ${candidates.size} candidates…")
                    val max = if (kind == "V2Ray") 1200 else 2500
                    val tasks = candidates.take(max).map { value -> pool.submit<Entry?> { test(kind, value) } }
                    val limit = if (kind == "V2Ray") 150 else 30
                    val good = tasks.mapNotNull { try { it.get() } catch (_: Exception) { null } }
                        .sortedBy { it.ms }.take(limit)
                    synchronized(entries) { entries.addAll(good) }
                    runOnUiThread { render() }
                }
                updateStatus("Scan complete — ${entries.size} reachable profiles")
            } catch (e: Exception) { updateStatus("Scan failed: ${e.message ?: "Unknown error"}") }
            finally { scanning = false; runOnUiThread { scan.isEnabled = true } }
        }
    }

    private fun download(url: String): List<String> {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 12000; conn.readTimeout = 15000
        conn.setRequestProperty("User-Agent", "ProxyHunter/2.0")
        return try {
            val raw = conn.inputStream.bufferedReader().use { it.readText() }
            val text = if (!raw.contains("://") && !Regex("""\d+\.\d+\.\d+\.\d+:\d+""").containsMatchIn(raw))
                try { String(android.util.Base64.decode(raw.trim(), android.util.Base64.DEFAULT)) } catch (_: Exception) { raw }
            else raw
            when {
                url.contains("mtproto", true) -> Regex("""(?:tg://proxy|https?://t\.me/proxy)\?[^\s\"'<>]+""", RegexOption.IGNORE_CASE).findAll(text).map { it.value }.toList()
                url.contains("Sub") -> Regex("""(?:vless|vmess|trojan|ss)://[^\s\"'<>]+""", RegexOption.IGNORE_CASE).findAll(text).map { it.value }.toList()
                else -> Regex("""\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b""").findAll(text).map { it.value }.toList()
            }
        } finally { conn.disconnect() }
    }

    private fun test(kind: String, value: String): Entry? {
        val start = System.nanoTime()
        return try {
            when (kind) {
                "MTProto" -> {
                    val q = query(value); val host = q["server"] ?: return null
                    val port = q["port"]?.toIntOrNull() ?: return null
                    Socket().use { it.connect(InetSocketAddress(host, port), 4000) }
                    Entry(kind, value, "$host:$port", elapsed(start))
                }
                "SOCKS5", "HTTP" -> {
                    val parts = value.split(":"); val host = parts[0]
                    val port = parts.getOrNull(1)?.toIntOrNull() ?: return null
                    Socket().use { s ->
                        s.soTimeout = 4000; s.connect(InetSocketAddress(host, port), 4000)
                        val out = s.getOutputStream(); val input = s.getInputStream()
                        if (kind == "SOCKS5") {
                            out.write(byteArrayOf(5, 1, 0)); out.flush()
                            if (input.read() != 5 || input.read() != 0) return null
                            val ip = byteArrayOf(149.toByte(), 154.toByte(), 167.toByte(), 51)
                            out.write(byteArrayOf(5, 1, 0, 1) + ip + byteArrayOf(1, 187.toByte())); out.flush()
                            val reply = ByteArray(4); var got = 0
                            while (got < 4) { val n = input.read(reply, got, 4 - got); if (n < 0) return null; got += n }
                            if (reply[1].toInt() != 0) return null
                        } else {
                            out.write("CONNECT 149.154.167.51:443 HTTP/1.1\r\nHost: 149.154.167.51:443\r\n\r\n".toByteArray()); out.flush()
                            val line = input.bufferedReader().readLine() ?: return null
                            if (!line.contains(" 200 ")) return null
                        }
                    }
                    Entry(kind, value, value, elapsed(start))
                }
                else -> {
                    val endpoint = v2Endpoint(value) ?: return null
                    Socket().use { it.connect(InetSocketAddress(endpoint.first, endpoint.second), 4000) }
                    Entry(kind, value, "${endpoint.first}:${endpoint.second}", elapsed(start))
                }
            }
        } catch (_: Exception) { null }
    }

    private fun v2Endpoint(link: String): Pair<String, Int>? {
        return try {
            if (link.startsWith("vmess://")) {
                val raw = android.util.Base64.decode(link.substringAfter("://").substringBefore("#"), android.util.Base64.DEFAULT)
                val j = JSONObject(String(raw)); j.getString("add") to j.getInt("port")
            } else {
                val uri = URI(link); val host = uri.host ?: return null
                val port = uri.port
                if (port <= 0) null else host to port
            }
        } catch (_: Exception) { null }
    }

    private fun query(link: String): Map<String, String> = link.substringAfter("?", "").split("&").mapNotNull {
        val p = it.split("=", limit = 2)
        if (p.size == 2) URLDecoder.decode(p[0], "UTF-8") to URLDecoder.decode(p[1], "UTF-8") else null
    }.toMap()

    private fun elapsed(start: Long) = ((System.nanoTime() - start) / 1_000_000).coerceAtLeast(1)
    private fun updateStatus(message: String) = runOnUiThread { status.text = message }

    private fun render() {
        output.removeAllViews()
        val snapshot = synchronized(entries) { entries.toList() }
        if (snapshot.isEmpty()) {
            output.addView(TextView(this).apply { text = "No scan results yet. Tap SCAN ALL PROXIES to begin."; setTextColor(Color.LTGRAY); setPadding(8, 24, 8, 24) })
            return
        }
        snapshot.groupBy { it.kind }.forEach { (kind, list) ->
            output.addView(TextView(this).apply { text = "$kind  (${list.size})"; textSize = 16f; setTextColor(Color.rgb(96, 165, 250)); setPadding(6, 16, 6, 6); setTypeface(null, 1) })
            list.forEach { entry ->
                val item = TextView(this).apply {
                    text = "${entry.label}     ${entry.ms} ms\n${entry.value.take(150)}"
                    textSize = 11f; setTextColor(Color.rgb(226, 232, 240)); setPadding(12, 12, 12, 12)
                    setBackgroundColor(Color.rgb(30, 41, 59)); setOnClickListener { showEntryActions(entry) }
                }
                val lp = LinearLayout.LayoutParams(-1, -2); lp.setMargins(0, 4, 0, 4)
                output.addView(item, lp)
            }
        }
    }

    private fun showEntryActions(entry: Entry) {
        val actions = arrayOf("Connect / Open", "Copy profile", "Save to manager")
        AlertDialog.Builder(this).setTitle(entry.label).setItems(actions) { _, which ->
            when (which) {
                0 -> connect(entry)
                1 -> copy(entry.value)
                2 -> { save(entry); Toast.makeText(this, "Profile saved", Toast.LENGTH_SHORT).show() }
            }
        }.show()
    }

    private fun connect(entry: Entry) {
        when (entry.kind) {
            "MTProto" -> openUri(entry.value)
            "SOCKS5" -> openUri("tg://socks?server=${Uri.encode(entry.value.substringBefore(':'))}&port=${entry.value.substringAfter(':')}")
            "V2Ray" -> {
                copy(entry.value)
                val packages = listOf("com.v2ray.ang", "app.hiddify.com")
                val pm = packageManager
                val target = packages.firstOrNull { try { pm.getPackageInfo(it, 0); true } catch (_: Exception) { false } }
                if (target != null) pm.getLaunchIntentForPackage(target)?.let { startActivity(it) }
                else AlertDialog.Builder(this).setMessage("Profile copied. Install v2rayNG or Hiddify, open it, then import the profile from clipboard.")
                    .setPositiveButton("OK", null).show()
            }
            else -> { copy(entry.value); Toast.makeText(this, "HTTP proxy copied. Configure it in your browser or system proxy settings.", Toast.LENGTH_LONG).show() }
        }
    }

    private fun openUri(value: String) {
        try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(value))) }
        catch (_: Exception) { copy(value); Toast.makeText(this, "No compatible app found. Link copied.", Toast.LENGTH_LONG).show() }
    }

    private fun copy(value: String) {
        val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cb.setPrimaryClip(ClipData.newPlainText("ProxyHunter profile", value))
        Toast.makeText(this, "Copied to clipboard", Toast.LENGTH_SHORT).show()
    }
    private fun copyResults() {
        val text = synchronized(entries) { entries.joinToString("\n") { it.value } }
        if (text.isBlank()) Toast.makeText(this, "No results yet", Toast.LENGTH_SHORT).show() else copy(text)
    }

    private fun savedEntries(): JSONArray = try { JSONArray(prefs.getString("saved", "[]")) } catch (_: Exception) { JSONArray() }
    private fun save(entry: Entry) {
        val arr = savedEntries()
        if ((0 until arr.length()).any { arr.optJSONObject(it)?.optString("value") == entry.value }) return
        arr.put(JSONObject().put("kind", entry.kind).put("value", entry.value).put("label", entry.label).put("ms", entry.ms))
        prefs.edit().putString("saved", arr.toString()).apply()
    }
    private fun showSaved() {
        val arr = savedEntries(); if (arr.length() == 0) { Toast.makeText(this, "No saved profiles", Toast.LENGTH_SHORT).show(); return }
        val labels = (0 until arr.length()).map { i -> val o = arr.getJSONObject(i); "${o.optString("kind")} — ${o.optString("label")}" }.toTypedArray()
        AlertDialog.Builder(this).setTitle("Saved Profiles").setItems(labels) { _, index ->
            val o = arr.getJSONObject(index); val entry = Entry(o.optString("kind"), o.optString("value"), o.optString("label"), o.optLong("ms"))
            AlertDialog.Builder(this).setTitle(entry.label).setItems(arrayOf("Connect / Open", "Copy", "Delete")) { _, action ->
                when (action) { 0 -> connect(entry); 1 -> copy(entry.value); 2 -> { val next = JSONArray(); for (i in 0 until arr.length()) if (i != index) next.put(arr.get(i)); prefs.edit().putString("saved", next.toString()).apply(); Toast.makeText(this, "Deleted", Toast.LENGTH_SHORT).show() } }
            }.show()
        }.show()
    }

    override fun onDestroy() { super.onDestroy(); pool.shutdownNow() }
}
