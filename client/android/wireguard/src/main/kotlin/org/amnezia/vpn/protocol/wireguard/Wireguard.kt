package org.amnezia.vpn.protocol.wireguard

import android.net.VpnService.Builder
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.isActive
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.amnezia.awg.GoBackend
import org.amnezia.vpn.protocol.Protocol
import org.amnezia.vpn.protocol.NativeSessionGuard
import org.amnezia.vpn.protocol.NativeSessionIdentity
import org.amnezia.vpn.protocol.NativeSessionDescriptor
import org.amnezia.vpn.protocol.NativeSessionBinding
import org.amnezia.vpn.protocol.ProtocolState
import org.amnezia.vpn.protocol.ProtocolState.CONNECTED
import org.amnezia.vpn.protocol.ProtocolState.DISCONNECTED
import org.amnezia.vpn.protocol.ProtocolState.UNKNOWN
import org.amnezia.vpn.protocol.Statistics
import org.amnezia.vpn.protocol.LargeRouteEstablishment
import org.amnezia.vpn.protocol.bootstrapRouteSubset
import org.amnezia.vpn.protocol.routeDestinationParcelExceedsRecommendation
import org.amnezia.vpn.protocol.VpnException
import org.amnezia.vpn.protocol.VpnStartException
import org.amnezia.vpn.util.LibraryLoader.loadSharedLibrary
import org.amnezia.vpn.util.Log
import org.amnezia.vpn.util.asSequence
import org.amnezia.vpn.util.net.InetEndpoint
import org.amnezia.vpn.util.net.InetNetwork
import org.amnezia.vpn.util.net.parseInetAddress
import org.amnezia.vpn.util.optStringOrNull
import org.json.JSONObject

private const val TAG = "Wireguard"
private const val MAX_UNREADABLE_HANDSHAKE_READS = 5

/**
 * Parses the UAPI handshake field without allowing malformed native output to
 * escape as a coroutine failure. A missing or malformed value is unknown;
 * callers must not treat that as proof that the tunnel is connected.
 */
internal fun parseLastHandshakeTime(config: String?): Long? {
    if (config == null) return null
    for (line in config.lineSequence()) {
        if (!line.startsWith("last_handshake_time_sec=")) continue
        line.substringAfter('=').trim().toLongOrNull()?.let { return it }
    }
    return null
}

internal fun wireguardStateForHandshake(lastHandshake: Long): ProtocolState? = when {
    lastHandshake > 0L -> CONNECTED
    lastHandshake == 0L -> null
    lastHandshake == -1L -> DISCONNECTED
    else -> UNKNOWN
}

internal fun shouldRetryHandshakeRead(lastHandshake: Long, unreadableReads: Int): Boolean =
    lastHandshake == -2L && unreadableReads in 1 until MAX_UNREADABLE_HANDSHAKE_READS

open class Wireguard : Protocol() {

    private val nativeSessionGuard = NativeSessionGuard()
    @Volatile private var tunnelHandle: Int = -1
    private var config: WireguardConfig? = null // save config for reconnect
    protected open val ifName: String = "amn0"
    private lateinit var scope: CoroutineScope
    private var statusJob: Job? = null
    private var statusJobGeneration = 0L
    private var migrationConnectionNonce: String = ""
    private var cleanedNonce: String = ""
    private var pendingStart: Any? = null
    private var pendingStartJob: Job? = null
    private var pendingCleanupUnconfirmed = false
    private var pendingStartCancelled = false
    override val migrationCleanupObservation: String?
        get() = nativeSessionGuard.locked {
            if (tunnelHandle >= 0) return@locked null
            cleanedNonce.takeIf { it.isNotEmpty() }?.let {
                JSONObject().put("connectionNonce", it).put("nativeCleanupConfirmed", true).apply {
                    nativeSessionGuard.cleanupIdentity()?.let { identity ->
                        put("serviceInstanceId", identity.serviceInstanceId)
                        put("serviceActivationId", identity.serviceActivationId)
                    }
                }.toString()
            }
        }
    override val migrationObservation: String?
        get() {
        return nativeSessionGuard.locked {
            val active = config ?: return null
            if (tunnelHandle < 0) return null
            val native = GoBackend.awgGetConfig(tunnelHandle) ?: return null
            val fields = native.lineSequence().mapNotNull {
                val split = it.indexOf('=')
                if (split < 0) null else it.substring(0, split) to it.substring(split + 1)
            }.toMap()
            if (fields["public_key"] != active.publicKeyHex) return null
            val handshake = fields["last_handshake_time_sec"]?.toLongOrNull() ?: return null
            val publicBytes = active.publicKeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val names = mapOf("jc" to "Jc", "jmin" to "Jmin", "jmax" to "Jmax",
                "s1" to "S1", "s2" to "S2", "s3" to "S3", "s4" to "S4",
                "h1" to "H1", "h2" to "H2", "h3" to "H3", "h4" to "H4",
                "i1" to "I1", "i2" to "I2", "i3" to "I3", "i4" to "I4", "i5" to "I5",
                "header_protection_key" to "HeaderProtectionKey", "content_padding_addition" to "ContentPaddingAddition",
                "rekey_after_time" to "RekeyAfterTime", "rekey_timeout" to "RekeyTimeout",
                "reject_after_time" to "RejectAfterTime", "keepalive_timeout" to "KeepaliveTimeout",
                "max_handshake_attempts" to "MaxHandshakeAttempts", "random_trailers" to "RandomTrailers", "disable_cookies" to "DisableCookies")
            fun digest(value: String) = java.security.MessageDigest.getInstance("SHA-256")
                .digest(value.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            val parameterDigests = JSONObject()
            for (key in listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "ContentPaddingAddition"))
                parameterDigests.put(key, digest("0"))
            for (key in listOf("I1", "I2", "I3", "I4", "I5")) parameterDigests.put(key, digest(""))
            for ((nativeKey, key) in names) fields[nativeKey]?.let { value ->
                val normalized = if (key == "HeaderProtectionKey") {
                    android.util.Base64.encodeToString(value.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), android.util.Base64.NO_WRAP)
                } else value.trim()
                parameterDigests.put(key, digest(normalized))
            }
            return JSONObject().apply {
                put("peerPublicKey", android.util.Base64.encodeToString(publicBytes, android.util.Base64.NO_WRAP))
                put("lastHandshakeMs", (handshake * 1000).toString())
                put("rxBytes", fields["rx_bytes"]?.toLongOrNull() ?: 0)
                put("txBytes", fields["tx_bytes"]?.toLongOrNull() ?: 0)
                put("deviceIpv4Address", active.addresses.firstOrNull { it.isIpv4 }?.toString()?.substringBefore('/') ?: "")
                put("backendVersion", GoBackend.awgVersion())
                put("parameterDigests", parameterDigests)
                put("connectionNonce", migrationConnectionNonce)
                put("awg3Capable", fields.containsKey("random_trailers") && fields.containsKey("disable_cookies"))
                fields["header_protection_key"]?.let { key ->
                    val raw = key.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                    put("headerProtectionKeyHash", java.security.MessageDigest.getInstance("SHA-256")
                        .digest(raw).joinToString("") { "%02x".format(it) })
                }
            }.toString()
        
        }
    }

    override val statistics: Statistics
        get() {
        return nativeSessionGuard.locked {
            if (tunnelHandle == -1) return Statistics.EMPTY_STATISTICS
            val config = GoBackend.awgGetConfig(tunnelHandle) ?: return Statistics.EMPTY_STATISTICS
            return Statistics.build {
                var optsCount = 0
                config.splitToSequence("\n").forEach { line ->
                    with(line) {
                        when {
                            startsWith("rx_bytes=") -> setRxBytes(substring(9).toLong()).also { ++optsCount }
                            startsWith("tx_bytes=") -> setTxBytes(substring(9).toLong()).also { ++optsCount }
                            else -> {}
                        }
                    }
                    if (optsCount == 2) return@forEach
                }
            }
        
        }
    }

    override fun internalInit() {
        if (!isInitialized) loadSharedLibrary(context, "wg-go")
        if (this::scope.isInitialized) {
            scope.cancel()
        }
        scope = CoroutineScope(Dispatchers.IO)
    }

    override suspend fun startVpn(config: JSONObject, vpnBuilder: Builder, protect: (Int) -> Boolean) {
        val wireguardConfig = parseConfig(config)
        val descriptor = NativeSessionDescriptor(
            NativeSessionIdentity(config.optString("nativeServiceInstanceId", ""), config.optString("nativeServiceActivationId", ""), config.optString("migrationConnectionNonce", "")),
            config.optString("nativeSessionServerId", ""), config.optString("protocol", "").uppercase(java.util.Locale.ROOT))
        val routes = interfaceRoutes(wireguardConfig)
        val subset = bootstrapRouteSubset(routes)
        val job = currentCoroutineContext()[Job]
        val token = Any()
        val staged = nativeSessionGuard.locked {
            if (pendingStart != null || pendingCleanupUnconfirmed) throw VpnStartException("VPN establishment or cleanup pending")
            migrationConnectionNonce = config.optString("migrationConnectionNonce", "")
            cleanedNonce = ""
            if (tunnelHandle >= 0 || subset == null || !routeDestinationParcelExceedsRecommendation(routes)) {
                start(wireguardConfig, vpnBuilder, protect)
                this.config = wireguardConfig
                nativeSessionGuard.activate(descriptor)
                false
            } else {
                pendingStart = token
                pendingStartCancelled = false
                pendingStartJob = job
                // Record ownership while exposing UNKNOWN, never a live handle
                // or an idle grant while the unconsumed interface is pending.
                nativeSessionGuard.activate(descriptor)
                nativeSessionGuard.beginCleanup()
                true
            }
        }
        if (!staged) return
        var descriptorFd: ParcelFileDescriptor? = null
        val establishment = LargeRouteEstablishment(context)
        var activationAttempted = false
        var completed = false
        var primaryFailure: Throwable? = null
        try {
            descriptorFd = establishment.establish(vpnBuilder, wireguardConfig.addresses, routes,
                configureSmall = { buildVpnInterfaceWithRoutes(wireguardConfig, vpnBuilder, subset!!) },
                appendFinal = { applyInterfaceRoutes(routes, vpnBuilder) },
                ensureOwner = { nativeSessionGuard.locked {
                    if (pendingStart !== token || pendingStartCancelled || job?.isActive == false)
                        throw kotlinx.coroutines.CancellationException("VPN establishment owner cancelled")
                } })
            currentCoroutineContext().ensureActive()
            nativeSessionGuard.locked {
                if (pendingStart !== token || pendingStartCancelled || job?.isActive == false || tunnelHandle >= 0)
                    throw VpnStartException("VPN establishment superseded")
                activationAttempted = true
                start(wireguardConfig, vpnBuilder, protect, establishedTun = descriptorFd)
                // Cancellation can arrive during synchronous native TurnOn.
                // Retire only this reservation's new handle before publishing.
                if (pendingStartCancelled || job?.isActive == false) {
                    if (tunnelHandle >= 0) turnOffVpn()
                    throw kotlinx.coroutines.CancellationException("VPN establishment cancelled during native activation")
                }
                this.config = wireguardConfig
                nativeSessionGuard.activate(descriptor)
                completed = true
            }
        } catch (error: Throwable) {
            primaryFailure = error
            try { nativeSessionGuard.locked {
                if (pendingStart === token && tunnelHandle >= 0) turnOffVpn()
            } } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
            throw error
        } finally {
            var descriptorClosed = false
            var closeFailure: Throwable? = null
            try { descriptorFd?.close(); descriptorClosed = true }
            catch (error: Throwable) { closeFailure = error }
            finally { nativeSessionGuard.locked {
                if (pendingStart === token) {
                    val nativeRetired = completed || !activationAttempted ||
                        nativeSessionGuard.idleObservation(false).state == org.amnezia.vpn.protocol.NativeIdleState.VERIFIED_RETIRED
                    pendingCleanupUnconfirmed = !descriptorClosed || !establishment.cleanupConfirmed || !nativeRetired
                    if (pendingCleanupUnconfirmed) {
                        cleanedNonce = ""
                        nativeSessionGuard.beginCleanup()
                    }
                    pendingStart = null
                    pendingStartJob = null
                    pendingStartCancelled = false
                    if (tunnelHandle < 0 && !pendingCleanupUnconfirmed) {
                        cleanedNonce = migrationConnectionNonce
                        nativeSessionGuard.confirmedCleanup()
                        state.value = DISCONNECTED
                    }
                }
            } }
            closeFailure?.let { if (primaryFailure != null) primaryFailure.addSuppressed(it) else throw it }
        }
    }

    protected open fun parseConfig(config: JSONObject): WireguardConfig {
        val configData = config.getJSONObject("wireguard_config_data")
        return WireguardConfig.build {
            configWireguard(config, configData)
            configSplitTunneling(config)
            configAppSplitTunneling(config)
        }
    }

    protected fun WireguardConfig.Builder.configWireguard(config: JSONObject, configData: JSONObject) {
        configData.getString("client_ip").split(",").map { address ->
            InetNetwork.parse(address.trim())
        }.forEach(::addAddress)

        config.optStringOrNull("dns1")?.let { dns ->
            addDnsServer(parseInetAddress(dns.trim()))
        }

        config.optStringOrNull("dns2")?.let { dns ->
            addDnsServer(parseInetAddress(dns.trim()))
        }

        val defRoutes = hashSetOf(
            InetNetwork("0.0.0.0", 0),
            InetNetwork("::", 0)
        )
        val routes = hashSetOf<InetNetwork>()
        configData.getJSONArray("allowed_ips").asSequence<String>().map { route ->
            InetNetwork.parse(route.trim())
        }.forEach(routes::add)
        // if the allowed IPs list contains at least one non-default route, disable global split tunneling
        if (routes.any { it !in defRoutes }) disableSplitTunneling()
        addRoutes(routes)

        configData.optStringOrNull("mtu")?.let { setMtu(it.toInt()) }

        val host = configData.getString("hostName").let { parseInetAddress(it.trim()) }
        val port = configData.getInt("port")
        setEndpoint(InetEndpoint(host, port))

        if (configData.optBoolean("isObfuscationEnabled")) {
            setUseProtocolExtension(true)
            configExtensionParameters(configData)
        }

        configData.optStringOrNull("persistent_keep_alive")?.let { setPersistentKeepalive(it) }
        configData.getString("client_priv_key").let { setPrivateKeyHex(it.base64ToHex()) }
        configData.getString("server_pub_key").let { setPublicKeyHex(it.base64ToHex()) }
        configData.optStringOrNull("psk_key")?.let { setPreSharedKeyHex(it.base64ToHex()) }
    }

    protected fun WireguardConfig.Builder.configExtensionParameters(configData: JSONObject) {
        configData.optStringOrNull("Jc")?.let { setJc(it.toInt()) }
        configData.optStringOrNull("Jmin")?.let { setJmin(it.toInt()) }
        configData.optStringOrNull("Jmax")?.let { setJmax(it.toInt()) }
        configData.optStringOrNull("S1")?.let { setS1(it.toInt()) }
        configData.optStringOrNull("S2")?.let { setS2(it.toInt()) }
        configData.optStringOrNull("S3")?.let { setS3(it.toInt()) }
        configData.optStringOrNull("S4")?.let { setS4(it.toInt()) }
        configData.optStringOrNull("H1")?.trim()?.let { if (it.isNotEmpty()) setH1(it) }
        configData.optStringOrNull("H2")?.trim()?.let { if (it.isNotEmpty()) setH2(it) }
        configData.optStringOrNull("H3")?.trim()?.let { if (it.isNotEmpty()) setH3(it) }
        configData.optStringOrNull("H4")?.trim()?.let { if (it.isNotEmpty()) setH4(it) }
        configData.optStringOrNull("I1")?.let { setI1(it) }
        configData.optStringOrNull("I2")?.let { setI2(it) }
        configData.optStringOrNull("I3")?.let { setI3(it) }
        configData.optStringOrNull("I4")?.let { setI4(it) }
        configData.optStringOrNull("I5")?.let { setI5(it) }
        configData.optStringOrNull("HeaderProtectionKey")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setHeaderProtectionKey(it.base64ToHex()) }
        configData.optStringOrNull("ContentPaddingAddition")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setContentPaddingAddition(it) }
        configData.optStringOrNull("RekeyAfterTime")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRekeyAfterTime(it) }
        configData.optStringOrNull("RekeyTimeout")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRekeyTimeout(it) }
        configData.optStringOrNull("RejectAfterTime")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRejectAfterTime(it) }
        configData.optStringOrNull("KeepaliveTimeout")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setKeepaliveTimeout(it) }
        configData.optStringOrNull("MaxHandshakeAttempts")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setMaxHandshakeAttempts(it) }
        configData.optStringOrNull("RandomTrailers")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRandomTrailers(it) }
        configData.optStringOrNull("DisableCookies")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setDisableCookies(it) }
    }

    private fun start(
        config: WireguardConfig,
        vpnBuilder: Builder,
        protect: (Int) -> Boolean,
        stopExistingVpn: Boolean = false,
        establishedTun: ParcelFileDescriptor? = null
    ) {
        if (!stopExistingVpn && tunnelHandle != -1) {
            Log.w(TAG, "Tunnel already up")
            return
        }

        val unionCallbacks = if (config.useIncludedUnion)
            UnionVpnCallbacks.create(context, config.includedApplications, protect) else null
        val settings = config.toWgUserspaceString()
        val unionPolicy = if (unionCallbacks == null) "" else
            JSONObject().put("sites", org.json.JSONArray(config.includedAddresses.map { it.toString() }))
                .put("dns", org.json.JSONArray(config.dnsServers.map { it.hostAddress })).toString()
        if (establishedTun == null) buildVpnInterface(config, vpnBuilder)

        (establishedTun ?: vpnBuilder.establish()).use { tunFd ->
            if (stopExistingVpn && tunnelHandle != -1) {
                turnOffVpn()
            }
            if (tunFd == null) {
                throw VpnStartException("Create VPN interface: permission not granted or revoked")
            }
            Log.i(TAG, "awg-go backend ${GoBackend.awgVersion()}")
            val fd = tunFd.detachFd()
            cleanedNonce = ""
            nativeSessionGuard.replacedNativeHandle()
            tunnelHandle = try {
                if (unionCallbacks == null) GoBackend.awgTurnOn(ifName, fd, settings)
                else GoBackend.awgTurnOnUnion(ifName, fd, settings, unionCallbacks, unionPolicy)
            } catch (error: UnsatisfiedLinkError) {
                // The JNI entry was never called; ownership stayed with Kotlin.
                ParcelFileDescriptor.adoptFd(fd).close()
                throw VpnStartException("Wireguard backend does not support the requested routing policy")
            }
        }

        if (tunnelHandle < 0) {
            tunnelHandle = -1
            throw VpnStartException("Wireguard tunnel creation error")
        }

        val sockets = listOf(GoBackend.awgGetSocketV4(tunnelHandle), GoBackend.awgGetSocketV6(tunnelHandle)).filter { it >= 0 }
        if (sockets.isEmpty() || sockets.any { !protect(it) }) {
            turnOffVpn()
            throw VpnStartException("Protect VPN interface: permission not granted or revoked")
        }
        launchStatusJob()
    }

    private fun launchStatusJob() {
        Log.d(TAG, "Launch status job")
        val expectedStatusGeneration = ++statusJobGeneration
        val expectedHandle = tunnelHandle
        val statusFlow = state
        var expectedState = statusFlow.value
        statusJob = scope.launch {
            if (expectedState != ProtocolState.CONNECTING && expectedState != ProtocolState.RECONNECTING)
                return@launch
            // Extra reads only while a freshly protected tunnel reports zero.
            val started = System.nanoTime()
            val earlyReadsMs = longArrayOf(125, 250, 500, 750, 1000, 1500, 2000)
            var nextRead = 0
            var unreadableHandshakeReads = 0
            while (true) {
                val lastHandshake = nativeSessionGuard.locked {
                    if (!isActive || expectedStatusGeneration != statusJobGeneration ||
                        expectedHandle != tunnelHandle || statusFlow !== state) return@launch
                    if (statusFlow.value != expectedState) return@launch
                    getLastHandshake()
                }
                Log.v(TAG, "lastHandshake=$lastHandshake")
                if (lastHandshake == -2L) {
                    nextRead = earlyReadsMs.size
                    unreadableHandshakeReads++
                    nativeSessionGuard.locked {
                        if (!isActive || expectedStatusGeneration != statusJobGeneration ||
                            expectedHandle != tunnelHandle || statusFlow !== state) return@launch
                        if (!statusFlow.compareAndSet(expectedState, UNKNOWN)) return@launch
                        expectedState = UNKNOWN
                    }
                    if (shouldRetryHandshakeRead(lastHandshake, unreadableHandshakeReads)) {
                        delay(1000)
                        continue
                    }
                } else {
                    unreadableHandshakeReads = 0
                }
                when (val nextState = wireguardStateForHandshake(lastHandshake)) {
                    null -> {
                        var waitMs = 1000L
                        if (nextRead < earlyReadsMs.size) {
                            val elapsedMs = (System.nanoTime() - started) / 1_000_000L
                            // Never race to catch up after a slow UAPI read or a delayed wakeup.
                            while (nextRead < earlyReadsMs.size && earlyReadsMs[nextRead] - elapsedMs < 100L)
                                nextRead++
                            if (nextRead < earlyReadsMs.size)
                                waitMs = earlyReadsMs[nextRead++] - elapsedMs
                        }
                        delay(waitMs)
                    }
                    else -> {
                        if (nextState == UNKNOWN) {
                            Log.w(TAG, "Unable to determine WireGuard handshake state")
                        }
                        nativeSessionGuard.locked {
                            if (!isActive || expectedStatusGeneration != statusJobGeneration ||
                                expectedHandle != tunnelHandle || statusFlow !== state) return@launch
                            // A service stop may already have published DISCONNECTING
                            // while its native teardown is waiting for this monitor.
                            if (!statusFlow.compareAndSet(expectedState, nextState)) return@launch
                            statusJob = null
                        }
                        break
                    }
                }
            }
        }
    }

    private fun getLastHandshake(): Long {
        return nativeSessionGuard.locked {
        if (tunnelHandle == -1) {
            Log.e(TAG, "Trying to get config of a non-existent tunnel")
            return -1
        }
        val config = GoBackend.awgGetConfig(tunnelHandle)
        if (config == null) {
            Log.e(TAG, "Failed to get tunnel config")
            return -2
        }
        val lastHandshake = parseLastHandshakeTime(config)
        if (lastHandshake == null) {
            Log.e(TAG, "Failed to get last_handshake_time_sec")
            return -2
        }
        return lastHandshake
    
        }
    }

    private fun turnOffVpn() {
        ++statusJobGeneration
        statusJob?.cancel()
        statusJob = null
        val handleToClose = tunnelHandle
        nativeSessionGuard.beginCleanup()
        tunnelHandle = -1
        GoBackend.awgTurnOff(handleToClose)
        // TurnOff closes the native device synchronously; additionally require
        // the owned handle to disappear before authorizing any legacy retry.
        if (handleToClose >= 0 && GoBackend.awgGetConfig(handleToClose) == null
            && GoBackend.awgGetSocketV4(handleToClose) < 0 && GoBackend.awgGetSocketV6(handleToClose) < 0) {
            cleanedNonce = migrationConnectionNonce
            nativeSessionGuard.confirmedCleanup()
        }
    }

    override fun readNativeIdleObservation(): org.amnezia.vpn.protocol.NativeIdleObservation = nativeSessionGuard.locked {
        nativeSessionGuard.idleObservation(tunnelHandle >= 0)
    }

    override fun readRestoredSessionBinding(): NativeSessionBinding? = nativeSessionGuard.locked {
        val observation = migrationObservation ?: return@locked null
        val objectValue = JSONObject(observation)
        nativeSessionGuard.binding(objectValue.optString("peerPublicKey", ""), objectValue.optString("deviceIpv4Address", ""))
    }

    override fun stopVpnIfBound(expected: NativeSessionIdentity): Boolean = nativeSessionGuard.stopIfBound(expected) { stopVpn() }

    override fun retireUnstartedSession(descriptor: NativeSessionDescriptor): Boolean = nativeSessionGuard.locked {
        if (tunnelHandle != -1 || pendingStart != null || pendingStartJob != null || pendingCleanupUnconfirmed
            || config != null || migrationConnectionNonce.isNotEmpty() || cleanedNonce.isNotEmpty()) return@locked false
        if (!nativeSessionGuard.retireNeverStarted(descriptor)) return@locked false
        migrationConnectionNonce = descriptor.identity.connectionNonce
        cleanedNonce = descriptor.identity.connectionNonce
        true
    }

    override fun stopVpn() {
        return nativeSessionGuard.locked {
        if (pendingStart != null) pendingStartCancelled = true
        pendingStartJob?.cancel()
        if (tunnelHandle == -1) {
            Log.w(TAG, "Tunnel already down")
            return
        }
        turnOffVpn()
        state.value = DISCONNECTED
    
        }
    }

    override fun reconnectVpn(vpnBuilder: Builder, protect: (Int) -> Boolean) {
        return nativeSessionGuard.locked {
        val config = this.config ?: throw VpnException("Reconnect config is empty")
        start(config, vpnBuilder, protect, true)
    
        }
    }
}
