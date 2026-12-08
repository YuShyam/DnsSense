package com.yushyam.dnssense.engine

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Parcelable
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.yushyam.dnssense.data.model.NetworkSnapshot
import com.yushyam.dnssense.data.model.NetworkTransport

/**
 * 跨版本網路狀態與 Captive Portal 感知器 (Dual-Track & Pre-Connect Network Observer)
 *
 * 相容 Android 8~14 (API 26~34)：整合預設網路追蹤、未驗證 Wi-Fi 雙軌監聽與預連線廣播感知，
 * 並提供對應目標網路句柄以供指定介面探測 (Network-Bound Probing)。
 */
class NetworkObserver(private val context: Context) {

    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager =
        appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    private val stateLock = Any()
    private var defaultCallback: ConnectivityManager.NetworkCallback? = null
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var wifiStateReceiver: BroadcastReceiver? = null

    private var defaultNetwork: Network? = null
    private var defaultSnapshot: NetworkSnapshot? = null
    private var wifiNetwork: Network? = null
    private var wifiSnapshot: NetworkSnapshot? = null
    private var preConnectWifiSnapshot: NetworkSnapshot? = null
    private var lastDispatchedSnapshot: NetworkSnapshot? = null
    private var lastDispatchedNetwork: Network? = null

    /**
     * 取得目前有效網路狀態快照 (Get Current Effective Network Snapshot)
     *
     * 優先採用已附著之 Wi-Fi（即使尚未完成驗證），其次為預連線 Wi-Fi 或系統預設網路。
     */
    fun currentSnapshot(): NetworkSnapshot = resolveLiveOrCachedState().first

    /**
     * 取得目前建議用於連線探測之目標網路 (Get Current Target Network Handle)
     */
    fun currentTargetNetwork(): Network? = resolveLiveOrCachedState().second

    /**
     * 啟動三軌網路狀態監聽 (Start Dual-Track Callbacks & Wi-Fi Pre-Connect Receiver)
     */
    fun start(onChanged: (NetworkSnapshot, Network?) -> Unit) {
        stop()

        val defaultCb = createNetworkCallback(
            onAvailableBlock = { network ->
                val caps = getCapabilitiesSafely(network)
                synchronized(stateLock) {
                    defaultNetwork = network
                    if (caps != null) {
                        defaultSnapshot = buildSnapshot(caps)
                    }
                }
                dispatchIfChanged(onChanged)
            },
            onCapabilitiesChangedBlock = { network, caps ->
                val snapshot = buildSnapshot(caps)
                synchronized(stateLock) {
                    defaultNetwork = network
                    defaultSnapshot = snapshot
                }
                dispatchIfChanged(onChanged)
            },
            onLostBlock = { network ->
                synchronized(stateLock) {
                    if (defaultNetwork == network) {
                        defaultNetwork = null
                        defaultSnapshot = null
                    }
                }
                dispatchIfChanged(onChanged)
            }
        )
        defaultCallback = defaultCb

        val wifiCb = createNetworkCallback(
            onAvailableBlock = { network ->
                val caps = getCapabilitiesSafely(network)
                val fallbackSnapshot = if (caps != null) {
                    buildSnapshot(caps)
                } else {
                    NetworkSnapshot(
                        transport = NetworkTransport.WIFI,
                        ssid = readFallbackWifiSsid().ifEmpty { null },
                        isCaptivePortal = false,
                        isPreConnect = false
                    )
                }
                synchronized(stateLock) {
                    wifiNetwork = network
                    wifiSnapshot = fallbackSnapshot
                    preConnectWifiSnapshot = null
                }
                dispatchIfChanged(onChanged)
            },
            onCapabilitiesChangedBlock = { network, caps ->
                val snapshot = buildSnapshot(caps)
                synchronized(stateLock) {
                    wifiNetwork = network
                    wifiSnapshot = snapshot
                    preConnectWifiSnapshot = null
                }
                dispatchIfChanged(onChanged)
            },
            onLostBlock = { network ->
                synchronized(stateLock) {
                    if (wifiNetwork == network) {
                        val lostNetworkKey = wifiSnapshot?.networkKey
                        wifiNetwork = null
                        wifiSnapshot = null
                        if (preConnectWifiSnapshot != null &&
                            (lostNetworkKey == null || preConnectWifiSnapshot?.networkKey == lostNetworkKey)
                        ) {
                            preConnectWifiSnapshot = null
                        }
                    }
                }
                dispatchIfChanged(onChanged)
            }
        )
        wifiCallback = wifiCb

        val receiver = createWifiStateReceiver(onChanged)
        wifiStateReceiver = receiver

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                connectivityManager.registerDefaultNetworkCallback(defaultCb)
            } else {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
                connectivityManager.registerNetworkCallback(request, defaultCb)
            }
        } catch (_: Exception) {
            // 忽略系統偶發預設網路回呼註冊限制 (Ignore occasional callback registration limits)
        }

        try {
            val wifiRequest = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                .build()
            connectivityManager.registerNetworkCallback(wifiRequest, wifiCb)
        } catch (_: Exception) {
            // 忽略系統偶發 Wi-Fi 回呼註冊限制 (Ignore occasional Wi-Fi callback registration limits)
        }

        try {
            @Suppress("DEPRECATION")
            val filter = IntentFilter(WifiManager.NETWORK_STATE_CHANGED_ACTION)
            ContextCompat.registerReceiver(
                appContext,
                receiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        } catch (_: Exception) {
            // 忽略廣播接收器註冊異常 (Ignore receiver registration failure)
        }
    }

    /**
     * 停止所有網路監聽並清除快取狀態 (Stop All Observers & Clear State)
     */
    fun stop() {
        defaultCallback?.let {
            try {
                connectivityManager.unregisterNetworkCallback(it)
            } catch (_: Exception) {
                // 忽略重複註銷異常 (Ignore unregister failure)
            }
        }
        defaultCallback = null

        wifiCallback?.let {
            try {
                connectivityManager.unregisterNetworkCallback(it)
            } catch (_: Exception) {
                // 忽略重複註銷異常 (Ignore unregister failure)
            }
        }
        wifiCallback = null

        wifiStateReceiver?.let {
            try {
                appContext.unregisterReceiver(it)
            } catch (_: Exception) {
                // 忽略重複註銷異常 (Ignore unregister failure)
            }
        }
        wifiStateReceiver = null

        synchronized(stateLock) {
            defaultNetwork = null
            defaultSnapshot = null
            wifiNetwork = null
            wifiSnapshot = null
            preConnectWifiSnapshot = null
            lastDispatchedSnapshot = null
            lastDispatchedNetwork = null
        }
    }

    /**
     * 依 API 等級建立網路回呼實例 (Create Version-Guarded NetworkCallback)
     */
    private fun createNetworkCallback(
        onAvailableBlock: (Network) -> Unit,
        onCapabilitiesChangedBlock: (Network, NetworkCapabilities) -> Unit,
        onLostBlock: (Network) -> Unit
    ): ConnectivityManager.NetworkCallback {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Api31NetworkCallback(onAvailableBlock, onCapabilitiesChangedBlock, onLostBlock)
        } else {
            LegacyNetworkCallback(onAvailableBlock, onCapabilitiesChangedBlock, onLostBlock)
        }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private class Api31NetworkCallback(
        private val onAvailableBlock: (Network) -> Unit,
        private val onCapabilitiesChangedBlock: (Network, NetworkCapabilities) -> Unit,
        private val onLostBlock: (Network) -> Unit
    ) : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onAvailable(network: Network) = onAvailableBlock(network)
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
            onCapabilitiesChangedBlock(network, networkCapabilities)
        override fun onLost(network: Network) = onLostBlock(network)
    }

    private class LegacyNetworkCallback(
        private val onAvailableBlock: (Network) -> Unit,
        private val onCapabilitiesChangedBlock: (Network, NetworkCapabilities) -> Unit,
        private val onLostBlock: (Network) -> Unit
    ) : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = onAvailableBlock(network)
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
            onCapabilitiesChangedBlock(network, networkCapabilities)
        override fun onLost(network: Network) = onLostBlock(network)
    }

    /**
     * 建立 Wi-Fi 預連線狀態廣播接收器 (Create Pre-Connect Wi-Fi State BroadcastReceiver)
     */
    @Suppress("DEPRECATION")
    private fun createWifiStateReceiver(
        onChanged: (NetworkSnapshot, Network?) -> Unit
    ): BroadcastReceiver {
        return object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent?.action != WifiManager.NETWORK_STATE_CHANGED_ACTION) return

                val networkInfo = getParcelableExtraCompat(
                    intent,
                    WifiManager.EXTRA_NETWORK_INFO,
                    NetworkInfo::class.java
                )
                val wifiInfo = getParcelableExtraCompat(
                    intent,
                    WifiManager.EXTRA_WIFI_INFO,
                    WifiInfo::class.java
                )

                val cleanSsid = NetworkSnapshot.normalizeSsid(wifiInfo?.ssid)
                    .ifEmpty { NetworkSnapshot.normalizeSsid(networkInfo?.extraInfo) }
                    .ifEmpty { readFallbackWifiSsid() }

                val detailedState = networkInfo?.detailedState ?: return
                var shouldDispatch = false

                synchronized(stateLock) {
                    when (detailedState) {
                        NetworkInfo.DetailedState.CONNECTING,
                        NetworkInfo.DetailedState.AUTHENTICATING,
                        NetworkInfo.DetailedState.OBTAINING_IPADDR,
                        NetworkInfo.DetailedState.CONNECTED,
                        NetworkInfo.DetailedState.VERIFYING_POOR_LINK,
                        NetworkInfo.DetailedState.CAPTIVE_PORTAL_CHECK -> {
                            if (cleanSsid.isNotEmpty() && wifiNetwork == null) {
                                preConnectWifiSnapshot = NetworkSnapshot(
                                    transport = NetworkTransport.WIFI,
                                    ssid = cleanSsid,
                                    isCaptivePortal = false,
                                    isPreConnect = true
                                )
                                shouldDispatch = true
                            }
                        }
                        NetworkInfo.DetailedState.DISCONNECTED,
                        NetworkInfo.DetailedState.DISCONNECTING,
                        NetworkInfo.DetailedState.FAILED,
                        NetworkInfo.DetailedState.IDLE,
                        NetworkInfo.DetailedState.SCANNING,
                        NetworkInfo.DetailedState.SUSPENDED -> {
                            if (preConnectWifiSnapshot != null) {
                                preConnectWifiSnapshot = null
                                shouldDispatch = true
                            }
                        }
                        else -> Unit
                    }
                }

                if (shouldDispatch) {
                    dispatchIfChanged(onChanged)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun <T : Parcelable> getParcelableExtraCompat(
        intent: Intent,
        name: String,
        clazz: Class<T>
    ): T? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(name, clazz)
            } else {
                val raw: Parcelable? = intent.getParcelableExtra(name)
                if (clazz.isInstance(raw)) clazz.cast(raw) else null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 源頭節流並分派有效狀態（鎖外呼叫外部回呼以防死鎖）(Thread-Safe Deduplicated Dispatch)
     */
    private fun dispatchIfChanged(onChanged: (NetworkSnapshot, Network?) -> Unit) {
        val payload = synchronized(stateLock) {
            val (snapshot, targetNetwork) = resolveEffectiveStateLocked()
            val prev = lastDispatchedSnapshot
            if (prev != null &&
                prev.networkKey == snapshot.networkKey &&
                prev.isCaptivePortal == snapshot.isCaptivePortal &&
                prev.isPreConnect == snapshot.isPreConnect &&
                lastDispatchedNetwork == targetNetwork
            ) {
                null
            } else {
                lastDispatchedSnapshot = snapshot
                lastDispatchedNetwork = targetNetwork
                snapshot to targetNetwork
            }
        }
        if (payload != null) {
            onChanged(payload.first, payload.second)
        }
    }

    /**
     * 依優先序解析有效網路狀態：已附著 Wi-Fi > 預連線 Wi-Fi > 預設網路 > 無網路
     * (Resolve Effective State Priority Under Lock)
     */
    private fun resolveEffectiveStateLocked(): Pair<NetworkSnapshot, Network?> {
        val attachedWifi = wifiSnapshot
        if (attachedWifi != null) {
            return attachedWifi to wifiNetwork
        }
        val preConnectWifi = preConnectWifiSnapshot
        if (preConnectWifi != null) {
            return preConnectWifi to null
        }
        val activeDefault = defaultSnapshot
        if (activeDefault != null) {
            return activeDefault to defaultNetwork
        }
        return NetworkSnapshot(NetworkTransport.NONE) to null
    }

    private fun resolveLiveOrCachedState(): Pair<NetworkSnapshot, Network?> {
        synchronized(stateLock) {
            if (wifiSnapshot != null || preConnectWifiSnapshot != null || defaultSnapshot != null) {
                return resolveEffectiveStateLocked()
            }
        }
        return querySystemPreferredState()
    }

    @Suppress("DEPRECATION")
    private fun querySystemPreferredState(): Pair<NetworkSnapshot, Network?> {
        return try {
            val networks = connectivityManager.allNetworks
            for (net in networks) {
                val caps = getCapabilitiesSafely(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    return buildSnapshot(caps) to net
                }
            }
            val activeNet = connectivityManager.activeNetwork
                ?: return NetworkSnapshot(NetworkTransport.NONE) to null
            val activeCaps = getCapabilitiesSafely(activeNet)
                ?: return NetworkSnapshot(NetworkTransport.NONE) to null
            buildSnapshot(activeCaps) to activeNet
        } catch (_: Exception) {
            NetworkSnapshot(NetworkTransport.NONE) to null
        }
    }

    private fun getCapabilitiesSafely(network: Network): NetworkCapabilities? {
        return try {
            connectivityManager.getNetworkCapabilities(network)
        } catch (_: Exception) {
            null
        }
    }

    @Suppress("DEPRECATION")
    private fun readFallbackWifiSsid(): String {
        return try {
            NetworkSnapshot.normalizeSsid(wifiManager.connectionInfo?.ssid)
        } catch (_: Exception) {
            ""
        }
    }

    @Suppress("DEPRECATION")
    private fun buildSnapshot(caps: NetworkCapabilities): NetworkSnapshot {
        val isCaptive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val ssidFromCaps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    (caps.transportInfo as? WifiInfo)?.ssid
                } else {
                    null
                }
                val cleanCapsSsid = NetworkSnapshot.normalizeSsid(ssidFromCaps)
                val finalSsid = cleanCapsSsid.ifEmpty { readFallbackWifiSsid() }
                NetworkSnapshot(
                    transport = NetworkTransport.WIFI,
                    ssid = finalSsid.ifEmpty { null },
                    isCaptivePortal = isCaptive,
                    isPreConnect = false
                )
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                NetworkSnapshot(
                    transport = NetworkTransport.CELLULAR,
                    isCaptivePortal = isCaptive
                )
            }
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) -> {
                NetworkSnapshot(
                    transport = NetworkTransport.OTHER,
                    isCaptivePortal = isCaptive
                )
            }
            else -> NetworkSnapshot(NetworkTransport.NONE)
        }
    }
}
