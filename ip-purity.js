// IP 纯净度检测 v7 — Loon generic 节点脚本（htmlMessage 富文本，节点置顶+三组IP+风险评分+雷达）
// 纯净度以 IPPure 系数为准，危险度以 Scamalytics 为准。
// 数据源(免key): IPPure / Scamalytics / IP2Location.io / IPQuery / ip-api / iplocation

var nodeName = null, nodeInfo = {}, paramsObj = {};
try {
  var p = (typeof $environment !== "undefined" && $environment && $environment.params) || {};
  paramsObj = p;
  nodeInfo = p.nodeInfo || {};
  nodeName = p.node || nodeInfo.name || nodeInfo.tag || p.policyGroup || null;
} catch (e) {}
function keysOf(o) { try { return Object.keys(o || {}); } catch (e) { return []; } }

function req(url, viaNode, json, extraHeaders) {
  return new Promise(function (resolve) {
    var opt = { url: url, timeout: 5000, headers: { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15" } };
    if (extraHeaders) for (var k in extraHeaders) opt.headers[k] = extraHeaders[k];
    if (viaNode === true && nodeName) opt.node = nodeName;
    if (viaNode === "direct") opt.policy = "DIRECT";
    if (viaNode === "directNode") opt.node = "DIRECT";
    $httpClient.get(opt, function (err, resp, data) {
      if (err) return resolve(null);
      if (!json) return resolve({ status: resp && resp.status, data: data || "" });
      if (!data) return resolve(null);
      try { resolve(JSON.parse(data)); } catch (e) { resolve(null); }
    });
  });
}
async function timed(url, viaNode) {
  var t0 = Date.now();
  var r = await req(url, viaNode, false);
  return r ? { ms: Date.now() - t0, status: r.status, data: r.data } : null;
}
async function getJ(url, viaNode, retry) {
  var r = await req(url, viaNode, true);
  if (!r && retry) r = await req(url, viaNode, true);
  return r;
}
function mask(ip) {
  if (!ip) return "?";
  var a = String(ip).split(".");
  return a.length === 4 ? a[0] + ".**.**." + a[3] : String(ip).slice(0, 12) + "…";
}
function esc(s) {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function flag(cc) {
  if (!cc || cc.length !== 2) return "";
  return String.fromCodePoint(0x1F1E6 + cc.toUpperCase().charCodeAt(0) - 65, 0x1F1E6 + cc.toUpperCase().charCodeAt(1) - 65) + " ";
}
function riskLabel(s) { return s <= 15 ? "低风险" : s <= 40 ? "中等" : s <= 70 ? "偏高" : "高风险"; }
function scoreColor(s) { return s <= 40 ? "#1a9e3f" : s <= 70 ? "#e08a00" : "#d92c2c"; }
// 对称行：标签左、值右
function row(label, valueHtml) {
  return '<table width="100%" cellpadding="0" cellspacing="0" style="font-size:14px;line-height:1.5"><tr>' +
    '<td style="white-space:nowrap"><b>' + esc(label) + '</b></td>' +
    '<td align="right">' + valueHtml + "</td></tr></table>";
}
function section(t) { return '</br><b style="font-size:14px;color:#6959CD">—— ' + esc(t) + " ——</b></br>"; }
// 风险评分段专用：小一号 13px
function rowS(label, valueHtml) {
  return '<table width="100%" cellpadding="0" cellspacing="0" style="font-size:13px;line-height:1.5"><tr>' +
    '<td style="white-space:nowrap"><b>' + esc(label) + '</b></td>' +
    '<td align="right">' + valueHtml + "</td></tr></table>";
}

async function getLocal(exitIp) {
  // 必须真直连：依次试 node:"DIRECT" / policy:"DIRECT" / 国内源走规则，
  // 返回与出口相同说明没直连（被代理），换下一种。
  var attempts = [
    ["directNode", "https://myip.ipip.net"],
    ["direct", "https://myip.ipip.net"],
    ["directNode", "http://ip-api.com/json/?lang=zh-CN"],
    ["direct", "http://ip-api.com/json/?lang=zh-CN"],
    [false, "https://myip.ipip.net"],
    ["directNode", "https://cip.cc"],
    ["direct", "https://cip.cc"]
  ];
  // 全部并行试，按原优先级顺序取第一个真直连结果（判定不变，只是不串行等超时）
  var results = await Promise.all(attempts.map(async function (a) {
    var mode = a[0], url = a[1], ip = null, info = null;
    if (url.indexOf("ip-api") >= 0) {
      var d = await getJ(url, mode);
      if (d && d.query) { ip = d.query; info = d.status === "success" ? d : null; }
    } else {
      var t = await req(url, mode, false);
      var m = t && t.data.match(/\d+\.\d+\.\d+\.\d+/);
      if (m) ip = m[0];
    }
    return ip && ip !== exitIp ? { ip: ip, info: info } : null;
  }));
  for (var i = 0; i < results.length; i++) if (results[i]) return results[i];
  return { ip: null, info: null };
}

async function unlockChecks(landCc) {
  // 真实请求判定：经所选节点请求各家，请求成功才用落地国比对不支持名单。
  // trace 的 loc 是 CF 机房国（香港出口会变 SG），不用；只用它确认请求真通了。
  // 被 CF 拦截（403/429/503 挑战页）或超时 → null → 显示灰色「检测失败」，不冒充未解锁。
  async function traceOk(host) {
    var r = null;
    for (var i = 0; i < 3; i++) {
      r = await req("https://" + host + "/cdn-cgi/trace", true);
      if (r && r.status === 200 && /loc=[A-Z]{2}/.test(r.data)) break;
    }
    return !!(r && r.status === 200 && /loc=[A-Z]{2}/.test(r.data));
  }
  // 2026-12-24 五国手动节点实测：grok.com/claude.ai 的 trace 对机房出口频繁连接重置
  // （Grok 10/10、Claude 港/新全灭），但 api.anthropic.com 五国全通（401=可达）；
  // api.x.ai 偶通。trace 失败时用各家 API 接口兜底确认可达，仍失败才显示检测失败。
  async function apiOk(url) {
    for (var i = 0; i < 2; i++) {
      var r = await req(url, true);
      if (r && (r.status === 200 || r.status === 401 || r.status === 403)) return true;
    }
    return false;
  }
  async function grokOk() { return (await traceOk("grok.com")) || apiOk("https://api.x.ai/v1/models"); }
  async function claudeOk() { return (await traceOk("claude.ai")) || apiOk("https://api.anthropic.com/v1/models"); }
  var rs = await Promise.all([
    traceOk("chat.openai.com"),
    req("https://gemini.google.com/app", true),
    grokOk(),
    claudeOk()
  ]);
  function byLand(ok, block) {
    if (!ok || !landCc) return null;
    return block.indexOf(landCc) >= 0 ? "❌ 未解锁 · " + flag(landCc) + landCc : "✅ 支持 · " + flag(landCc) + landCc;
  }
  var ai = [];
  // 不支持名单按官方核对（2026-12-24）：OpenAI/Anthropic/Google 官方支持名单；
  // Gemini 香港 2026-03 起已开放（web/app 在名单内，仅 API 不在），HK 不入名单；
  // Grok xAI 无官方国家名单，按出口管制/制裁国。
  ai.push(["ChatGPT", byLand(rs[0], ["CN","HK","MO","RU","BY","IR","KP","SY","CU","VE"])]);
  var gm = rs[1];
  if (!gm || gm.status === 403 || gm.status === 429) gm = await req("https://gemini.google.com/app", true);
  var gmBlocked = gm && (gm.status === 451 || /isn.t currently supported|not supported in your|not available in your/i.test(gm.data));
  var gmOk = gm && gm.status === 200;
  ai.push(["Gemini", gmBlocked ? "❌ 未解锁" + (landCc ? " · " + flag(landCc) + landCc : "")
    : gmOk ? byLand(true, ["CN","RU","BY","IR","KP","SY","CU","AF"]) : null]);
  ai.push(["Grok", byLand(rs[2], ["CN","RU","BY","IR","KP","SY","CU","VE"])]);
  ai.push(["Claude", byLand(rs[3], ["CN","HK","MO","RU","BY","IR","KP","SY","CU","VE","AF","MM","YE"])]);
  return { ai: ai };
}

async function main() {
  var ippure = await getJ("https://my.ippure.com/v1/info", true, true);
  var ip = ippure && ippure.ip;
  if (!ip) { var t = await getJ("https://api.ipquery.io/", true); ip = t && t.ip; }
  if (!ip) {
    return $done({ title: "IP 纯净度检测", htmlMessage: '<font color="#d92c2c">取不到出口IP，节点可能不通 ❌</font>', icon: "checkmark.shield.system", "title-color": "#d92c2c" });
  }

  // 入口：nodeInfo.address 是入口域名，DoH 解析成 IP 后再查位置运营商
  var entryAddr = nodeInfo.address || nodeInfo.server || nodeInfo.host || null;
  var entryIp = entryAddr && /^\d+\.\d+\.\d+\.\d+$/.test(String(entryAddr).trim()) ? String(entryAddr).trim() : null;
  async function resolveEntry() {
    if (!entryIp && entryAddr) {
      try { var c = $persistentStore.read("entryIp:" + entryAddr); if (c && /^\d+\.\d+\.\d+\.\d+$/.test(c)) entryIp = c; } catch (e) {}
    }
    if (!entryIp && entryAddr) {
      var q = "?name=" + encodeURIComponent(entryAddr) + "&type=A";
      // 真直连解析：node:"DIRECT"（policy:"DIRECT" 在脚本里不生效，请求会走规则绕节点，
      // 入口域名经节点解析经常超时，新加坡入口十次九次失败就是这个原因）。
      // Google / Cloudflare / AliDNS 三路并行，取先成功的，单路超时 5s。
      function pickIp(doh) {
        var ans = doh && doh.Answer;
        if (ans) for (var i = 0; i < ans.length; i++) {
          if (ans[i].type === 1 && /^\d+\.\d+\.\d+\.\d+$/.test(ans[i].data)) return ans[i].data;
        }
        return null;
      }
      var racers = [
        getJ("https://dns.google/resolve" + q, "directNode"),
        req("https://cloudflare-dns.com/dns-query" + q, "directNode", true, { "Accept": "application/dns-json" }),
        getJ("https://dns.alidns.com/resolve" + q, "directNode")
      ].map(function (p) {
        return p.then(function (d) {
          var v = pickIp(d);
          if (!v) throw new Error("no answer");
          return v;
        });
      });
      entryIp = await new Promise(function (resolve) {
        var left = racers.length, done = false;
        racers.forEach(function (p) {
          p.then(function (v) { if (!done) { done = true; resolve(v); } },
                 function () { if (--left === 0 && !done) resolve(null); });
        });
      });
    }
    if (entryIp && entryAddr) { try { $persistentStore.write(entryIp, "entryIp:" + entryAddr); } catch (e) {} }
    return entryIp ? getJ("http://ip-api.com/json/" + entryIp + "?lang=zh-CN", "directNode") : null;
  }

  var rs = await Promise.all([
    getJ("https://api.ipquery.io/" + ip),
    getJ("http://ip-api.com/json/" + ip + "?fields=66846719&lang=zh-CN"),
    req("https://scamalytics.com/ip/" + ip, false),
    req("https://www.ip2location.io/" + ip, false),
    getJ("https://api.iplocation.net/?ip=" + ip),
    req("https://www.cloudflare.com/cdn-cgi/trace", true),
    resolveEntry(),
    getLocal(ip),
    timed("https://www.gstatic.com/generate_204", true),
    // 实测 dns.google/cloudflare-dns 直连全超时（拖满5s），AliDNS 直连约150ms
    timed("https://dns.alidns.com/resolve?name=example.com&type=A", "directNode"),
    req("https://ipv6.icanhazip.com", true),
    // 新加坡出口 edns 10s 也超时，重试只拖时长，单次5s不重试
    getJ("https://edns.ip-api.com/json", true),
    unlockChecks(ippure && ippure.countryCode),
    getJ("https://api6.ipify.org?format=json", true)
  ]);
  var iq = rs[0], ia = rs[1], scam = rs[2], ip2 = rs[3], il = rs[4], trace = rs[5], entry = rs[6];
  var localIp = rs[7] && rs[7].ip, latency = rs[8], dnsT = rs[9];
  var v6a = rs[10] && String(rs[10].data || "").trim();
  var v6b = rs[13] && rs[13].ip;
  var v6 = (v6a && v6a.indexOf(":") >= 0) ? v6a : (v6b && v6b.indexOf(":") >= 0 ? v6b : null);
  var edns = rs[11] && rs[11].dns;
  var local = (rs[7] && rs[7].info) || (localIp ? await getJ("http://ip-api.com/json/" + localIp + "?lang=zh-CN") : null);

  var html = '<div style="font-family:-apple-system,\'PingFang SC\',sans-serif;font-size:14px;line-height:1.5">';
  var plain = [], risks = [], wscores = []; // [100-分数, 权重]

  // 头部
  var cc = (ippure && ippure.countryCode) || (ia && ia.countryCode) || (iq && iq.location && iq.location.country_code);
  var place = [ia && ia.country, ia && ia.regionName, ia && ia.city].filter(Boolean).join(" · ")
    || [ippure && ippure.country, ippure && ippure.region, ippure && ippure.city].filter(Boolean).join(" · ");
  var isp = (ia && ia.isp) || (ippure && ippure.asOrganization) || "";
  var asn = (ippure && ippure.asn) ? "AS" + ippure.asn : ((ia && ia.as) || "").split(" ")[0];
  var regCountry = (il && il.country_code2) || null;
  // 原生/广播优先用 IPPure isBroadcast 字段（网络质量𝕏 同源），缺失才用注册地/使用地比对兜底
  var ippureBc = ippure && typeof ippure.isBroadcast === "boolean" ? ippure.isBroadcast : null;
  var broadcast = ippureBc !== null ? ippureBc : (regCountry && cc && regCountry !== cc);
  // 住宅/机房多源投票：IP2Location Usage Type / ip-api hosting / IPQuery datacenter / IPPure
  var ip2Usage = ip2 && (ip2.data.match(/Usage Type<\/label>\s*<p[^>]*>\s*\(([A-Z]+)\)/) || [])[1];
  // 加权投票：IP2Location DCH 与 IPPure 权重2，ip-api/IPQuery 对 Kirino 等易误判住宅，权重1
  var votes = [];
  if (ip2Usage === "DCH") votes.push([false, 2]);
  else if (ip2Usage === "ISP") votes.push([true, 2]);
  if (ia && typeof ia.hosting === "boolean") votes.push([!ia.hosting, 1]);
  if (iq && iq.risk && typeof iq.risk.is_datacenter === "boolean") votes.push([!iq.risk.is_datacenter, 1]);
  if (ippure && typeof ippure.isResidential === "boolean") votes.push([ippure.isResidential, 2]);
  var resW = votes.reduce(function (a, v) { return a + (v[0] ? v[1] : 0); }, 0);
  var dcW = votes.reduce(function (a, v) { return a + (v[0] ? 0 : v[1]); }, 0);
  var resVotes = votes.filter(function (v) { return v[0]; }).length, dcVotes = votes.length - resVotes;
  // 家宽运营商名单：命中直接判住宅（权重最高，纠正 IP2Location DCH 误判，如 Virgin Media）
  var homeIsp = /virgin media|chunghwa|中華電信|中华电信|comcast|at&t|verizon|deutsche telekom|orange|sk broadband|\bkt\b|ntt|china telecom|china unicom|china mobile|中国电信|中国联通|中国移动|t-mobile|vodafone|telefonica|telstra|rogers|bell canada|shaw|sky broadband|bt group|british telecom|kpn|swisscom|telia|telenor|softbank|kddi|au one|hkt|hong kong broadband|singtel|starhub|m1 limited|maxis|celcom|true internet|ais fibre|fpt telecom|viettel|pldt|globe telecom|reliance jio|bharti airtel|tata play|bsnl|etisalat|du telecom|stc|ooredoo|mtn|vodacom|claro|movistar|telmex|izzi|totalplay|oi telecom|vivo|tim brasil|net virtua/i;
  var ispHit = homeIsp.test(isp + " " + ((ippure && ippure.asOrganization) || ""));
  // 机房/住宅优先 IPPure isResidential 字段，其次家宽名单纠偏，再其次投票（平票机房）
  var ippureRes = ippure && typeof ippure.isResidential === "boolean" ? ippure.isResidential : null;
  var isRes = ispHit ? true : ippureRes !== null ? ippureRes : !votes.length ? null : resW > dcW ? true : false;
  var attr = (isRes === null ? "" : isRes ? "🏠 住宅" : "🏢 机房") +
    (broadcast ? " · 📡 广播" : (ippureBc !== null || regCountry) ? " · 🌐 原生" : "");
  var voteNote = ispHit ? "（家宽运营商）" : ippureRes !== null ? "（IPPure）" : votes.length ? "（" + (isRes ? resVotes : dcVotes) + "/" + votes.length + "源判" + (isRes ? "住宅" : "机房") + "）" : "";
  var fs = ippure && typeof ippure.fraudScore === "number" ? ippure.fraudScore : null;

  // 顶部：节点置顶，本地/入口/落地三组标签左、值右对齐，和下面段一致
  if (nodeName) html += row("节点", '<font color="#6959CD">' + esc(nodeName) + "</font>");
  function ipGroup(label, addr, info) {
    var ok = info && info.status === "success";
    var pos = ok ? flag(info.countryCode) + [info.country, info.regionName, info.city].filter(Boolean).join(" ") : "获取失败";
    var op = ok && info.isp ? info.isp : "获取失败";
    return row(label, esc(addr || "获取失败")) + row("位置", esc(pos)) + row("运营商", esc(op));
  }
  html += ipGroup("本地IP", localIp, local);
  html += ipGroup("入口IP", entryIp, entry);
  // 落地位置/运营商以 IPPure 为准统一（与属性/系数同源），ip-api 只兜底
  var landInfo = ippure && ippure.country ? { status: "success", countryCode: ippure.countryCode, country: ippure.country, regionName: ippure.region, city: ippure.city, isp: ippure.asOrganization } : (ia && ia.status === "success" ? ia : null);
  html += ipGroup("落地IP", ip, landInfo);
  if (asn) html += row("ASN", esc(asn));
  if (attr) html += row("属性", esc(attr) + (voteNote ? ' <span style="color:#8a8a8e;font-size:12px">' + esc(voteNote) + "</span>" : ""));
  if (fs !== null) {
    wscores.push([100 - fs, 0.4]); // IPPure 40%
    if (fs > 70) risks.push("IPPure 系数 " + fs + "%，风险偏高");
  }
  plain.push(mask(ip) + " " + place + (fs !== null ? " 系数" + fs + "%" : ""));


  // 风险评分（只留准的四个，13px；综合参考/风险原因/风险等级并入本段）
  html += section("风险评分");
  if (fs !== null) html += rowS("IPPure", '<font color="' + scoreColor(fs) + '">系数 ' + fs + "% · " + riskLabel(fs) + "</font>");
  var scamScore = scam && (scam.data.match(/Fraud Score:\s*(\d+)/) || [])[1];
  if (scamScore !== undefined && scamScore !== null) {
    var ss = parseInt(scamScore, 10);
    html += rowS("Scamalytics", '<font color="' + scoreColor(ss) + '">危险度 ' + ss + "/100 · " + riskLabel(ss) + "</font>");
    plain.push("Scamalytics 危险度 " + ss);
    wscores.push([100 - ss, 0.3]); // Scamalytics 30%
    if (ss > 40) risks.push("Scamalytics 危险度 " + ss + "，欺诈风险偏高");
  }
  var ip2Score = ip2 && (ip2.data.match(/Fraud Score<\/label>\s*<p[^>]*>\s*(\d+)/) || [])[1];
  var ip2Type = ip2 && (ip2.data.match(/Usage Type<\/label>\s*<p[^>]*>\s*\(([A-Z]+)\)/) || [])[1];
  if (ip2Score !== undefined && ip2Score !== null) {
    var s2 = parseInt(ip2Score, 10);
    html += rowS("IP2Location.io", '<font color="' + scoreColor(s2) + '">风险 ' + s2 + "/100 · " + riskLabel(s2) + "</font>" +
      (ip2Type ? ' <span style="color:#8a8a8e;font-size:12px">' + esc(ip2Type) + "</span>" : ""));
    plain.push("IP2Location 风险 " + s2);
    wscores.push([100 - s2, 0.1]); // IP2Location 10%（易给99，降权）
  }
  if (iq && iq.risk) {
    var r = iq.risk;
    html += rowS("IPQuery", '<font color="' + scoreColor(r.risk_score) + '">风险 ' + r.risk_score + "/100 · " + riskLabel(r.risk_score) + "</font>");
    plain.push("IPQuery 风险 " + r.risk_score);
    wscores.push([100 - r.risk_score, 0.2]); // IPQuery 20%
    if (r.is_datacenter) risks.push("被识别为机房 / 托管网络");
    if (r.is_vpn || r.is_proxy) risks.push("被识别为 VPN/代理出口");
    if (r.is_tor) risks.push("Tor 出口");
  }
  if (broadcast) risks.push(ippureBc !== null ? "广播 IP（IPPure 判定：注册地与使用地不一致）" : "广播 IP：注册地 " + regCountry + " 与使用地 " + cc + " 不一致");

  var wsum = wscores.reduce(function (a, b) { return a + b[1]; }, 0);
  var avg = wsum ? Math.round(wscores.reduce(function (a, b) { return a + b[0] * b[1]; }, 0) / wsum) : null; // 缺源按剩余权重归一
  if (avg !== null) html += rowS("风险等级", '<font color="' + scoreColor(100 - avg) + '">' + (avg >= 70 ? "低风险" : avg >= 45 ? "中风险" : "高风险") + "</font>");
  var uniq = risks.filter(function (v, i, a) { return a.indexOf(v) === i; });
  if (uniq.length) {
    uniq.forEach(function (x) {
      html += '<p style="background-color:#fdf0f0;color:#7a1f1f;margin:2px 0;padding:2px 6px;font-size:13px"><font color="#d92c2c">风险</font>　' + esc(x) + "</p>";
    });
  } else {
    html += '<font color="#1a9e3f" style="font-size:13px">未发现明显风险标记</font></br>';
  }
  if (avg !== null) {
    html += rowS("综合参考", '<span style="font-size:22px"><b>' + avg + '</b></span><span style="color:#8a8a8e">/100</span> <span style="color:#8a8a8e;font-size:12px">加权合成</span>');
    plain.push("综合参考 " + avg + "/100");
  }

  // 网络雷达（含地理与连通）
  html += section("网络雷达");
  var tz = ia && ia.timezone, lat = ia && ia.lat, lon = ia && ia.lon;
  if (tz || (lat && lon)) html += row("时区 / 经纬度", esc([tz, (lat && lon) ? lat + ", " + lon : null].filter(Boolean).join(" · ")));
  // DNS 泄露：edns.ip-api 返回实际解析器所在国家（经节点请求唯一子域名）
  if (edns && edns.geo) {
    var geo = String(edns.geo);
    // 解析国名转代码与落地国代码比对（geo 形如 "Hong Kong - Cloudflare, Inc."）
    var geoName = geo.split(" - ")[0].trim().toLowerCase();
    var nameToCc = { "hong kong": "HK", "china": "CN", "taiwan": "TW", "japan": "JP", "singapore": "SG", "united states": "US", "united kingdom": "GB", "south korea": "KR", "korea": "KR", "germany": "DE", "netherlands": "NL", "canada": "CA", "australia": "AU", "france": "FR", "india": "IN", "brazil": "BR", "malaysia": "MY", "thailand": "TH", "vietnam": "VN", "indonesia": "ID", "philippines": "PH", "russia": "RU", "italy": "IT", "spain": "ES", "switzerland": "CH", "sweden": "SE", "norway": "NO", "denmark": "DK", "finland": "FI", "poland": "PL", "turkey": "TR", "israel": "IL", "united arab emirates": "AE", "south africa": "ZA", "mexico": "MX", "argentina": "AR", "chile": "CL", "new zealand": "NZ", "ireland": "IE", "belgium": "BE", "austria": "AT", "portugal": "PT", "greece": "GR", "czech republic": "CZ", "czechia": "CZ", "romania": "RO", "hungary": "HU", "ukraine": "UA", "egypt": "EG", "nigeria": "NG", "kenya": "KE", "pakistan": "PK", "bangladesh": "BD", "sri lanka": "LK", "nepal": "NP", "cambodia": "KH", "myanmar": "MM", "laos": "LA", "macao": "MO", "macau": "MO", "mongolia": "MN" };
    var geoCc = nameToCc[geoName] || null;
    var leak = geoCc === "CN" && cc !== "CN";
    var same = geoCc && cc && geoCc === cc;
    html += row("DNS 泄露", leak ? '<font color="#d92c2c">❌ 泄露 · 解析在 ' + esc(geo) + "</font>"
      : same ? '<font color="#1a9e3f">✅ 未泄露 · ' + esc(geo) + "</font>"
      : '<font color="#e08a00">⚠️ 解析出口 ' + esc(geo) + "</font>");
  } else {
    html += row("DNS 泄露", '<span style="color:#8a8a8e">检测失败</span>');
  }
  var warp = trace && (trace.data.match(/warp=(\w+)/) || [])[1];
  var colo = trace && (trace.data.match(/colo=(\w+)/) || [])[1];
  if (warp) html += row("WARP", warp === "on" ? '<font color="#1a9e3f">✅ ON' + (colo ? " · " + colo : "") + "</font>" : '<span style="color:#8a8a8e">OFF</span>');
  html += row("节点连通", latency && latency.status === 204 ? '<font color="#1a9e3f">✅ 正常</font>' : '<font color="#d92c2c">❌ 异常</font>'); // 复用 generate_204 延迟请求实测

  if (latency) html += row("节点延迟", latency.ms + " ms");
  // IPv4 用落地 IP 本身判定（IPPure 经节点返回 IPv4 地址即实测）；IPv6 两路经节点，超时灰色不冒充不支持
  html += '<table width="100%" cellpadding="0" cellspacing="0" style="font-size:13px;line-height:1.5"><tr><td style="white-space:nowrap"><b>IPv4 / IPv6</b></td><td align="right" style="white-space:nowrap">IPv4 ' +
    (/^\d+\.\d+\.\d+\.\d+$/.test(ip) ? "✅" : '<span style="color:#8a8a8e">检测失败</span>') + " · IPv6 " +
    (v6 ? "✅" : '<span style="color:#8a8a8e">检测失败</span>') + "</td></tr></table>";
  if (dnsT) html += row("DNS 解析", dnsT.ms + " ms" + (dnsT.status === 200 ? " · DoH ✅" : ""));
  var now = new Date();
  html += row("更新时间", ("0" + now.getHours()).slice(-2) + ":" + ("0" + now.getMinutes()).slice(-2) + ":" + ("0" + now.getSeconds()).slice(-2));

  // 解锁检测（已与主批次并行完成）
  try {
    var unlocks = rs[12];
    function unlockRows(list) {
      list.forEach(function (u) {
        html += row(u[0], u[1] ? '<font color="' + (u[1].indexOf("✅") === 0 ? "#1a9e3f" : "#d92c2c") + '">' + esc(u[1]) + "</font>"
          : '<span style="color:#8a8a8e">检测失败</span>');
      });
    }
    html += section("AI 解锁");
    unlockRows(unlocks.ai);
  } catch (e) {}

  $notification.post("IP 纯净度检测", mask(ip) + (nodeName ? " · " + nodeName : ""), plain.join("\n"));
  $done({ title: "IP 纯净度检测", htmlMessage: html + "</div>", icon: "checkmark.shield.system", "title-color": "#1a9e3f" });
}
main().catch(function (e) {
  $done({ title: "IP 纯净度检测", htmlMessage: '<font color="#d92c2c">脚本出错：' + esc(e) + "</font>", icon: "checkmark.shield.system", "title-color": "#d92c2c" });
});
