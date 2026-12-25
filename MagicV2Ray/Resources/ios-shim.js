// iOS WKWebView bridge for Magic V2Ray WebUI.
// Injected at document start before vars.js / helper.js / main.js.
(function () {
    'use strict';
    if (window.ksu) return;

    var boot = window.__MV_IOS_BOOT__ || {};
    var post = function (payload) {
        try {
            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.magicV2Ray) {
                window.webkit.messageHandlers.magicV2Ray.postMessage(payload);
            }
        } catch (e) { /* ignore */ }
    };

    var _seq = 0;
    function wrapCallback(cbName) {
        if (typeof cbName === 'function') {
            var id = '__mv_ios_cb_' + (++_seq);
            window[id] = function () {
                try { cbName.apply(null, arguments); } finally { delete window[id]; }
            };
            return id;
        }
        return String(cbName || '');
    }

    var _appSettings = String(boot.appSettings || '');
    var _decoyOpts = {};
    try { _decoyOpts = JSON.parse(boot.iosDecoyOpts || '{}') || {}; } catch (e) { _decoyOpts = {}; }
    if (!_decoyOpts.waitMode) _decoyOpts.waitMode = 'bait-ttl';
    if (typeof _decoyOpts.fragmentAfterDecoy !== 'boolean') _decoyOpts.fragmentAfterDecoy = true;

    window.ksu = {
        mode: function () { return 'nonroot'; },
        datadir: function () { return String(boot.datadir || ''); },
        moddir: function () { return String(boot.moddir || ''); },
        stubdir: function () { return String(boot.stubdir || ''); },
        overrideDir: function () { return String(boot.overrideDir || ''); },
        socksLoopback: function () { return String(boot.socksLoopback || '127.0.0.1:10808'); },
        sdk: function () { return 0; },

        exec: function (command, options, callback) {
            post({ action: 'exec', command: String(command || ''), callback: wrapCallback(callback) });
        },
        httpRequest: function (optionsJson, callback) {
            post({ action: 'httpRequest', options: String(optionsJson || '{}'), callback: wrapCallback(callback) });
        },
        httpDownload: function (optionsJson, callback) {
            post({ action: 'httpDownload', options: String(optionsJson || '{}'), callback: wrapCallback(callback) });
        },
        latencyProbe: function (host, port, callback) {
            post({
                action: 'latencyProbe',
                host: String(host || '127.0.0.1'),
                port: Number(port) || 10808,
                callback: wrapCallback(callback)
            });
        },
        latencyProbeReset: function () { },

        trafficStats: function () {
            return JSON.stringify(window.__MV_IOS_STATS__ || { running: false, txBytes: 0, rxBytes: 0 });
        },
        getSystemDnsServers: function () {
            return JSON.stringify(boot.systemDns || ['1.1.1.1', '8.8.8.8']);
        },
        localAddresses: function () {
            return JSON.stringify(boot.localAddresses || []);
        },
        listPackages: function () { return '[]'; },
        getPackagesInfo: function () { return '[]'; },

        getAppSettings: function () { return _appSettings; },
        setAppSettings: function (j) {
            _appSettings = String(j || '');
            post({ action: 'setAppSettings', json: _appSettings });
        },
        toast: function (msg) {
            post({ action: 'toast', text: String(msg || '') });
        },
        openUrl: function (u) {
            post({ action: 'openUrl', url: String(u || '') });
        },
        syncStatus: function () { },
        appLogAdd: function () { }
    };

    // Provide reliable clipboard read/write under file:// WKWebView origin.
    try {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {
                readText: function () { return Promise.resolve(String(boot.clipboard || '')); },
                writeText: function (text) {
                    var s = String(text == null ? '' : text);
                    boot.clipboard = s;
                    post({ action: 'clipboardWrite', text: s });
                    return Promise.resolve();
                }
            }
        });
    } catch (e) { /* keep default */ }

    // Inject iOS Decoy SNI Wait Mode controls right under Traffic Settings > Auto Spoof SNI.
    document.addEventListener('DOMContentLoaded', function () {
        var autoSpoof = document.getElementById('set-auto-spoof');
        if (!autoSpoof) return;
        var box = autoSpoof.closest('.settings-group-box');
        if (!box || document.getElementById('ios-decoy-panel')) return;

        var vi = /^vi/i.test(navigator.language || '');
        var panel = document.createElement('div');
        panel.id = 'ios-decoy-panel';
        panel.style.cssText = 'margin-top:10px;padding-top:10px;border-top:1px solid var(--md-outline-variant);';
        panel.innerHTML =
            '<div class="setting-item-row">' +
                '<label for="set-ios-decoy-mode"><span>' + (vi ? 'Chế độ đợi mồi SNI (iOS)' : 'iOS Decoy SNI Wait Mode') + '</span>' +
                '<small>' + (vi ? 'Đợi gói mồi decoy SNI hoàn tất trước khi gửi ClientHello thật.' : 'Wait for decoy SNI bait completion before transmitting real ClientHello.') + '</small></label>' +
                '<select id="set-ios-decoy-mode">' +
                    '<option value="bait-ttl">Low-TTL Bait + Wait (FIONWRITE + RTT)</option>' +
                    '<option value="bait-handshake">Full Decoy Handshake Wait</option>' +
                    '<option value="sendfile-probe">XNU Sendfile Probe + Fallback</option>' +
                '</select>' +
            '</div>' +
            '<div class="setting-item-row toggle-row">' +
                '<label for="set-ios-decoy-frag"><span>' + (vi ? 'Chia nhỏ TLS sau khi mồi SNI' : 'Fragment TLS after Decoy Bait') + '</span>' +
                '<small>' + (vi ? 'Kết hợp cắt nhỏ ClientHello thật ngay sau khi đợi mồi SNI xong.' : 'Split real ClientHello chunks immediately after decoy SNI completes.') + '</small></label>' +
                '<input type="checkbox" id="set-ios-decoy-frag">' +
            '</div>';
        box.appendChild(panel);

        var modeSel = document.getElementById('set-ios-decoy-mode');
        var fragChk = document.getElementById('set-ios-decoy-frag');
        modeSel.value = _decoyOpts.waitMode || 'bait-ttl';
        fragChk.checked = !!_decoyOpts.fragmentAfterDecoy;

        var persist = function () {
            _decoyOpts.waitMode = modeSel.value;
            _decoyOpts.fragmentAfterDecoy = !!fragChk.checked;
            post({ action: 'setIOSDecoyOpts', json: JSON.stringify(_decoyOpts) });
        };
        modeSel.addEventListener('change', persist);
        fragChk.addEventListener('change', persist);
    });
})();
