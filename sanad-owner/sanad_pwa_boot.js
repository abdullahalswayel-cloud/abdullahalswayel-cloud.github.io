(function () {
  'use strict';

  function detectIos() {
    var ua = window.navigator.userAgent || '';
    var plat = window.navigator.platform || '';
    return (
      /iPad|iPhone|iPod/.test(ua) ||
      (plat === 'MacIntel' && window.navigator.maxTouchPoints > 1)
    );
  }

  function detectStandalone() {
    var mq = false;
    try {
      mq = window.matchMedia && window.matchMedia('(display-mode: standalone)').matches;
    } catch (_) {}
    return Boolean(mq || window.navigator.standalone === true);
  }

  function normalizeActivationFragment(rawHash) {
    if (!rawHash || rawHash.length < 2) return null;
    var body = rawHash.charAt(0) === '#' ? rawHash.slice(1) : rawHash;
    if (body.charAt(0) === '/') body = body.slice(1);
    if (body.indexOf('activate?') === 0) {
      body = body.slice('activate?'.length);
    } else if (body.indexOf('activate&') === 0) {
      body = body.slice('activate&'.length);
    }
    var hasTokenHint =
      body.indexOf('token=') !== -1 ||
      body.indexOf('t=app_') !== -1 ||
      /app_[A-Za-z0-9_\-]{20,252}/.test(body);
    if (!hasTokenHint) return null;

    if (body.indexOf('=') !== -1) {
      return 'sanadowner://activate?' + body;
    }
    return body;
  }

  var bootState = {
    isIos: detectIos(),
    isStandalone: detectStandalone(),
    initialLink: null,
    heldInstallLink: null,
    linkCallback: null,
    firstFrameRendered: false
  };

  function captureAndScrubCurrentHash(notifyWarm) {
    var rawHash = window.location.hash || '';
    var normalized = normalizeActivationFragment(rawHash);
    if (!normalized) return;

    try {
      window.history.replaceState(
        window.history.state,
        '',
        window.location.pathname + window.location.search
      );
    } catch (_) {}

    bootState.isStandalone = detectStandalone();
    if (bootState.isIos && !bootState.isStandalone) {
      bootState.heldInstallLink = normalized;
      return;
    }

    if (notifyWarm && typeof bootState.linkCallback === 'function') {
      try {
        bootState.linkCallback(normalized);
      } catch (_) {}
    } else {
      bootState.initialLink = normalized;
    }
  }

  // Execute synchronously BEFORE flutter_bootstrap.js inspects location.hash
  captureAndScrubCurrentHash(false);

  window.addEventListener('hashchange', function () {
    captureAndScrubCurrentHash(true);
  });

  function dismissBootSplash() {
    if (bootState.firstFrameRendered) return;
    bootState.firstFrameRendered = true;
    var el = document.getElementById('sanad-boot-splash');
    if (!el) return;
    el.style.opacity = '0';
    window.setTimeout(function () {
      if (el && el.parentNode) el.parentNode.removeChild(el);
    }, 240);
  }

  window.addEventListener('flutter-first-frame', dismissBootSplash);

  window.addEventListener('DOMContentLoaded', function () {
    var retryBtn = document.getElementById('sanad-boot-retry');
    if (retryBtn) {
      retryBtn.addEventListener('click', function () {
        window.location.reload();
      });
    }
    window.setTimeout(function () {
      if (bootState.firstFrameRendered) return;
      var sub = document.getElementById('sanad-boot-sub');
      var btn = document.getElementById('sanad-boot-retry');
      if (sub) {
        sub.textContent =
          'تأخر تشغيل محرك العرض. تأكد من جودة الاتصال أو إيقاف «نمط المنع Lockdown Mode» لهذا الموقع في إعدادات سفاري، ثم أعد التحميل.';
      }
      if (btn) btn.style.display = 'inline-block';
    }, 18000);
  });

  window.__sanadBoot = {
    isIosSafariNotStandalone: function () {
      bootState.isStandalone = detectStandalone();
      return Boolean(bootState.isIos && !bootState.isStandalone);
    },
    getHeldInstallLink: function () {
      return bootState.heldInstallLink;
    },
    consumeInitialLink: function () {
      var v = bootState.initialLink;
      bootState.initialLink = null;
      return v;
    },
    setLinkCallback: function (cb) {
      bootState.linkCallback = cb;
    }
  };
})();
