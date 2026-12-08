import Java from "frida-java-bridge";
import ObjC from "frida-objc-bridge";

const MAXBODY = 500000;
let WANT = "";
let reported = false;
let appClient = null;

function hostOf(u) {
  try { return u.split("://")[1].split("/")[0].split(":")[0].toLowerCase(); } catch (e) { return ""; }
}
function inScope(h) {
  return WANT === "*" || (WANT !== "" && (h === WANT || h.endsWith("." + WANT)));
}
function hdrMap(h) {
  const o = {};
  for (let i = 0; i < h.size(); i++) o[h.name(i)] = h.value(i);
  return o;
}

function hookOkHttp() {
  Java.perform(() => {
    const targets = [
      ["okhttp3.internal.connection.RealCall", "getResponseWithInterceptorChain$okhttp"],
      ["okhttp3.internal.connection.RealCall", "getResponseWithInterceptorChain"],
      ["okhttp3.RealCall", "getResponseWithInterceptorChain"],
    ];
    for (const [cls, meth] of targets) {
      let RC;
      try { RC = Java.use(cls); } catch (e) { continue; }
      if (!RC[meth]) continue;
      RC[meth].implementation = function () {

        if (appClient === null) {
          try { appClient = this.getClient(); } catch (e) {}
        }
        const resp = this[meth]();
        try {
          const req = resp.request();
          const url = req.url().toString();
          if (inScope(hostOf(url))) {
            const map = hdrMap(req.headers());
            if (!reported) { reported = true; send({ type: "req", url, headers: map }); }

            send({ type: "traffic", method: req.method(), url, code: resp.code() });
          }
        } catch (e) {}
        return resp;
      };
      send({ type: "info", msg: `hooked ${cls}.${meth}` });
      return;
    }
    send({ type: "warn", msg: "no OkHttp RealCall found" });
  });
}

function hookNSURLSession() {
  const m = ObjC.classes.NSURLSession["- dataTaskWithRequest:completionHandler:"];
  const hook = (impl, label) => Interceptor.attach(impl, {
    onEnter(args) {
      try {
        const req = new ObjC.Object(args[2]);
        const url = req.URL().absoluteString().toString();
        if (!inScope(hostOf(url))) return;
        const map = {}, hf = req.allHTTPHeaderFields();
        if (hf) {
          const ks = hf.allKeys();
          for (let i = 0; i < ks.count(); i++) {
            const k = ks.objectAtIndex_(i).toString();
            map[k] = hf.objectForKey_(k).toString();
          }
        }
        if (!map["Cookie"]) {
          const store = ObjC.classes.NSHTTPCookieStorage.sharedHTTPCookieStorage();
          const cookies = store.cookiesForURL_(req.URL());
          if (cookies) {
            const parts = [];
            for (let i = 0; i < cookies.count(); i++) {
              const c = cookies.objectAtIndex_(i);
              parts.push(`${c.name()}=${c.value()}`);
            }
            if (parts.length) map["Cookie"] = parts.join("; ");
          }
        }
        if (!reported) { reported = true; send({ type: "req", url, headers: map }); }
      } catch (e) { send({ type: "warn", msg: `${label}: ${e}` }); }
    },
  });
  if (m) { hook(m.implementation, "dataTaskWithRequest:completionHandler:"); }
  const m2 = ObjC.classes.NSURLSession["- dataTaskWithRequest:"];
  if (m2) { hook(m2.implementation, "dataTaskWithRequest:"); }
  send({ type: "info", msg: "hooked NSURLSession" });
}

let cleanClient = null;
let appDerived = null;

const THREAD_PINS = {};

const PIN_STATS = { onThread: 0, failClosed: 0, offThread: 0, offThreadHosts: [],
                    reqTids: [], maxConcurrent: 0 };
let CONCURRENT = 0;

function inflightPins(h) {
  for (const tid in THREAD_PINS) {
    const ips = THREAD_PINS[tid][h];
    if (ips && ips.length) return ips;
  }
  return null;
}
let pinHookInstalled = false;
const IP_LITERAL = /^[0-9.]+$|:/;

function installPinHook() {
  if (pinHookInstalled) return;
  const InetAddress = Java.use("java.net.InetAddress");
  const UnknownHost = Java.use("java.net.UnknownHostException");
  const gabn = InetAddress.getAllByName.overload("java.lang.String");
  gabn.implementation = function (host) {
    const pins = THREAD_PINS[Process.getCurrentThreadId()];
    const h = host === null ? "" : ("" + host).toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (h !== "" && IP_LITERAL.test(h)) return gabn.call(InetAddress, host);
    let ips;
    if (pins === undefined) {
      ips = inflightPins(h);
      if (ips === null) return gabn.call(InetAddress, host);
      PIN_STATS.offThread++;
      if (PIN_STATS.offThreadHosts.length < 20) PIN_STATS.offThreadHosts.push(h);
    } else {
      ips = pins[h];
      if (!ips || !ips.length) {
        PIN_STATS.failClosed++;
        throw UnknownHost.$new("le-sournois: host not pinned by scope guard (fail-closed): " + h);
      }
      PIN_STATS.onThread++;
    }
    const out = [];
    for (const ip of ips) out.push(gabn.call(InetAddress, ip)[0]);
    return Java.array("java.net.InetAddress", out);
  };
  pinHookInstalled = true;
}

function systemDns() {
  return Java.use("okhttp3.Dns").SYSTEM.value;
}

function getCleanClient() {

  if (cleanClient === null) {
    cleanClient = Java.use("okhttp3.OkHttpClient$Builder").$new()
      .proxy(Java.use("java.net.Proxy").NO_PROXY.value)
      .followRedirects(false)
      .followSslRedirects(false)
      .dns(systemDns())
      .build();
  }
  return cleanClient;
}

function getAppClient() {

  if (appClient === null) return null;
  if (appDerived === null) {
    appDerived = appClient.newBuilder()
      .proxy(Java.use("java.net.Proxy").NO_PROXY.value)
      .followRedirects(false)
      .followSslRedirects(false)
      .dns(systemDns())
      .build();
  }
  return appDerived;
}

function b64ToBytes(b64) {

  const Base64 = Java.use("android.util.Base64");
  return Base64.decode(b64, 0);
}
function bytesToB64(bytes) {
  const Base64 = Java.use("android.util.Base64");
  return "" + Base64.encodeToString(bytes, 2);
}

function headerList(h) {
  const list = [];
  for (let i = 0; i < h.size(); i++) list.push([h.name(i), h.value(i)]);
  return list;
}

function doRequest(client, method, url, headers, bodyB64, ctype) {
  const RB = Java.use("okhttp3.Request$Builder");
  const RBody = Java.use("okhttp3.RequestBody");
  const MT = Java.use("okhttp3.MediaType");

  let b = RB.$new().url(url);

  for (const pair of headers) b = b.addHeader(pair[0], pair[1]);

  let rb = null;
  if (bodyB64 !== null && bodyB64 !== undefined) {
    const mt = ctype ? MT.parse(ctype) : null;
    rb = RBody.create(mt, b64ToBytes(bodyB64));
  }
  b = b.method(method, rb);

  const resp = client.newCall(b.build()).execute();
  const out = {
    code: resp.code(),
    headers: hdrMap(resp.headers()),
    headerList: headerList(resp.headers()),
    httpVersion: "" + resp.protocol(),
  };

  const sc = resp.headers("Set-Cookie");
  out.cookies = [];
  for (let i = 0; i < sc.size(); i++) out.cookies.push(("" + sc.get(i)).split(";")[0]);

  const peek = resp.peekBody(MAXBODY);
  const bytes = peek.bytes();
  out.bodyB64 = bytes.length ? bytesToB64(bytes) : "";
  const cl = resp.headers().get("Content-Length");
  out.bodyLen = cl ? parseInt(cl, 10) : bytes.length;
  out.truncated = out.bodyLen > bytes.length;
  resp.close();
  return out;
}

rpc.exports = {
  arm(domain) {
    WANT = String(domain).toLowerCase().replace(/^\./, "");
    reported = false;
    if (Java.available) hookOkHttp();
    else if (ObjC.available) hookNSURLSession();
    else send({ type: "warn", msg: "neither Java nor ObjC runtime" });
    return Java.available ? "android" : ObjC.available ? "ios" : Process.platform;
  },

  req(method, url, headers, bodyB64, ctype, mode, pins) {
    return new Promise((resolve) => {
      Java.perform(() => {
        try {
          installPinHook();
          const c = mode === "app" ? getAppClient() : getCleanClient();
          if (c === null) { resolve({ error: "no app client captured yet — trigger a request in the app first" }); return; }
          const mine = {};
          for (const h in (pins || {})) mine[h.toLowerCase()] = pins[h];
          const tid = Process.getCurrentThreadId();
          if (THREAD_PINS[tid] !== undefined) {
            resolve({ error: "le-sournois: concurrent request on the same thread refused" });
            return;
          }
          THREAD_PINS[tid] = mine;
          CONCURRENT++;
          if (CONCURRENT > PIN_STATS.maxConcurrent) PIN_STATS.maxConcurrent = CONCURRENT;
          if (PIN_STATS.reqTids.indexOf(tid) < 0 && PIN_STATS.reqTids.length < 32) PIN_STATS.reqTids.push(tid);
          try {
            resolve(doRequest(c, method, url, headers, bodyB64, ctype));
          } finally {
            CONCURRENT--;
            delete THREAD_PINS[tid];
          }
        } catch (e) { resolve({ error: "" + e }); }
      });
    });
  },

  hasClient() { return appClient !== null; },

  pinStats() {
    return Object.assign({ inflight: Object.keys(THREAD_PINS).length }, PIN_STATS);
  },

  pinProbe(pinnedHost, pinnedIp, otherHost) {
    return new Promise((resolve) => {
      Java.perform(() => {
        installPinHook();
        const InetAddress = Java.use("java.net.InetAddress");
        const r = {};
        const tid = Process.getCurrentThreadId();
        const one = (h) => { try { return "" + InetAddress.getAllByName(h)[0].getHostAddress(); }
                             catch (e) { return "ERR:" + e; } };
        THREAD_PINS[tid] = { [pinnedHost]: [pinnedIp] };
        try {
          r.sameThreadPinned = one(pinnedHost);
          r.sameThreadUnpinned = one(otherHost);
          Java.scheduleOnMainThread(() => {
            r.mainThreadPinned = one(pinnedHost);
            r.mainThreadTid = Process.getCurrentThreadId();
            r.callerTid = tid;
            delete THREAD_PINS[tid];
            r.inflightAfter = Object.keys(THREAD_PINS).length;

            resolve(r);
          });
        } catch (e) {
          delete THREAD_PINS[tid];
          resolve({ error: "" + e });
        }
      });
    });
  },

  evict() {
    return new Promise((resolve) => {
      Java.perform(() => {
        let n = 0;
        for (const c of [cleanClient, appDerived]) {
          if (c !== null) { c.connectionPool().evictAll(); n++; }
        }
        resolve(n);
      });
    });
  },

  webviewCookies(url) {
    return new Promise((resolve) => {
      Java.perform(() => {
        try {
          const CM = Java.use("android.webkit.CookieManager");
          const mgr = CM.getInstance();
          const c = mgr.getCookie(url);
          resolve(c ? "" + c : "");
        } catch (e) { resolve({ error: "" + e }); }
      });
    });
  },
};
