/* Warden dashboard — vanilla ES2020, no dependencies, strict-CSP compatible.
 *
 * Security rules enforced here:
 *   - API payloads are untrusted: every node is built with createElement and
 *     textContent, never by composing an HTML string.
 *   - No dynamic code evaluation, no inline event handlers.
 *   - Only same-origin requests (/api, /static).
 */
(function () {
  "use strict";

  /* ------------------------------------------------------------ i18n */
  const I18N = {
    en: {
      "a11y.skip": "Skip to content",
      "a11y.primaryNav": "Primary navigation",
      "a11y.toggleNav": "Toggle navigation",
      "app.tagline": "Local-first blue-team IOC workbench",
      "app.regionTitle": "Feed delivery region",
      "app.regionGlobal": "Global",
      "app.regionCN": "Mainland China",
      "app.loading": "Loading",
      "app.offline": "offline",

      "lang.switchLabel": "Language",
      "lang.auto": "Auto",
      "lang.autoHint": "Follow system locale",
      "lang.en": "English (en)",
      "lang.zh": "Simplified Chinese (zh-CN)",
      "lang.modeAuto": "{lang} · auto",

      "nav.dashboard": "Dashboard",
      "nav.lookup": "Lookup",
      "nav.clusters": "Clusters",
      "nav.feeds": "Feeds",
      "nav.about": "About",

      "common.retry": "Retry",
      "common.refresh": "Refresh",
      "common.refreshing": "Refreshing…",
      "common.copy": "Copy",
      "common.copied": "Copied to clipboard",
      "common.close": "Close",
      "common.error": "Something went wrong",
      "common.never": "never",
      "common.lastUpdated": "Updated {time}",
      "common.empty": "No data yet",

      "dash.title": "Dashboard",
      "dash.subtitle": "Local corpus health, feed status and the patterns hiding in your data.",
      "dash.total": "Unique IOCs",
      "dash.totalHint": "{feeds} feeds tracked · {size} on disk",
      "dash.new": "New last sync",
      "dash.newHint": "{dupes} duplicates ignored",
      "dash.dupes": "Duplicates ignored",
      "dash.dupesHint": "{observations} lifetime observations",
      "dash.feedHealth": "Healthy feeds",
      "dash.feedHealthHint": "{unconfigured} need an Auth-Key",
      "dash.byType": "Corpus by type",
      "dash.families": "Top malware families",
      "dash.sources": "Feed contribution",
      "dash.lastSync": "Last sync",
      "dash.noSync": "No sync recorded yet. Run a sync to populate the corpus.",
      "dash.topClusters": "Top pattern clusters",
      "dash.viewAll": "View all",
      "dash.syncMode": "Mode",
      "dash.duration": "Duration",
      "dash.feedsOk": "Feeds",
      "dash.observations": "Observations",
      "dash.domains": "Root domains",
      "dash.subnets": "/24 subnets",
      "dash.paths": "URI paths",
      "dash.syncNow": "Sync feeds",

      "lookup.title": "Indicator triage",
      "lookup.subtitle": "Paste a URL, domain, IP, hash, CVE or a raw log block. Defanged input is fine.",
      "lookup.placeholder": "hxxp://evil[.]example/gate.php\n47.98.12.34\nCVE-2021-44228",
      "lookup.submit": "Lookup",
      "lookup.hint": "Press / anywhere to jump here. The corpus is local; nothing leaves your machine unless you run enrichment.",
      "lookup.normalized": "Normalized",
      "lookup.matches": "Exact matches",
      "lookup.noMatches": "No exact match in the local corpus.",
      "lookup.patterns": "Pattern evidence",
      "lookup.enrich": "Enrich passively",
      "lookup.enrichTitle": "Passive enrichment",
      "lookup.enrichPrivacy": "Enrichment discloses the indicator to the selected third-party provider. Warden never resolves or visits the indicator itself.",
      "lookup.enrichRunning": "Querying providers…",
      "lookup.enrichDisabled": "Provider not configured. Add credentials in config.yaml to enable it.",
      "lookup.multiTitle": "{count} indicators found",
      "lookup.sources": "Sources",
      "lookup.score": "Score",
      "lookup.firstSeen": "First seen",
      "lookup.lastSeen": "Last seen",
      "lookup.family": "Family",
      "lookup.type": "Type",
      "lookup.rootDomain": "Root domain",
      "lookup.prefix": "/24 prefix",
      "lookup.path": "URI path",
      "lookup.copy": "Copy value",
      "lookup.took": "took",
      "lookup.indicator": "Indicator",

      "clusters.title": "Pattern clusters",
      "clusters.subtitle": "Attackers rotate subdomains, IPs and hosts; these clusters survive the rotation.",
      "clusters.rootDomain": "Root domains",
      "clusters.subnet": "/24 subnets",
      "clusters.path": "URI paths",
      "clusters.hintRoot": "Indicators sharing a registrable domain — catches subdomain rotation.",
      "clusters.hintSubnet": "Indicators inside the same /24 — catches VPS-neighbour rotation.",
      "clusters.hintPath": "Recurring URI paths across unrelated hosts — phishing kits and C2 beacons.",
      "clusters.filter": "Filter",
      "clusters.filterPlaceholder": "filter by key, source or sample",
      "clusters.limit": "Rows",
      "clusters.empty": "No clusters yet. Run a feed sync first.",
      "clusters.sources": "Sources",
      "clusters.samples": "Samples",
      "clusters.count": "Count",
      "clusters.score": "Score",
      "clusters.level": "Level",
      "clusters.key": "Cluster",
      "clusters.rank": "#",

      "feeds.title": "Feeds",
      "feeds.subtitle": "Public OSINT sources compiled into your local corpus. Passive only — Warden never visits them.",
      "feeds.syncNow": "Sync now",
      "feeds.syncing": "Syncing…",
      "feeds.syncStarted": "Sync started",
      "feeds.syncRunning": "A sync is already running",
      "feeds.syncFailed": "Sync failed",
      "feeds.syncDone": "Sync finished: {new} new, {dupes} duplicates",
      "feeds.name": "Feed",
      "feeds.status": "Status",
      "feeds.items": "Items",
      "feeds.new": "New",
      "feeds.dupes": "Dupes",
      "feeds.lastSuccess": "Last success",
      "feeds.details": "Feed details",
      "feeds.url": "Upstream URL",
      "feeds.resolvedUrl": "Last resolved URL",
      "feeds.format": "Format",
      "feeds.category": "Category",
      "feeds.region": "Region",
      "feeds.requiresKey": "Auth-Key",
      "feeds.hint": "Feeds live in config.yaml (feeds.disabled, feeds.extra). Abuse.ch exports need a free Auth-Key: set WARDEN_ABUSECH_AUTH_KEY.",
      "feeds.export": "Export",
      "feeds.exportJson": "JSON",
      "feeds.exportCsv": "CSV",
      "feeds.exportStix": "STIX 2.1",
      "feeds.never": "never",
      "feeds.error": "Last error",
      "feeds.token": "API token",
      "feeds.tokenHint": "This server requires a bearer token for sync/enrich. It is stored in this browser tab only.",
      "feeds.tokenSave": "Use token",
      "feeds.tokenClear": "Clear",
      "feeds.view": "Details",

      "status.ok": "ok",
      "status.error": "error",
      "status.running": "running",
      "status.pending": "pending",
      "status.unconfigured": "auth-key required",
      "status.disabled": "disabled",
      "status.not_modified": "unchanged",

      "risk.critical": "critical",
      "risk.high": "high",
      "risk.medium": "medium",
      "risk.low": "low",
      "risk.info": "info",
      "risk.unknown": "unknown",

      "sync.mode.manual": "manual",
      "sync.mode.startup": "startup",
      "sync.mode.schedule": "schedule",
      "sync.mode.dry_run": "dry-run",

      "category.phishing": "phishing",
      "category.malware": "malware",
      "category.c2": "C2",
      "category.brute-force": "brute-force",
      "category.vulnerability": "vulnerability",
      "category.compromised-host": "compromised host",
      "category.custom": "custom",

      "about.title": "About",
      "about.subtitle": "Build, runtime and safety notes for this local workbench.",
      "about.runtime": "Runtime",
      "about.version": "Version",
      "about.go": "Go",
      "about.os": "Platform",
      "about.commit": "Commit",
      "about.built": "Built",
      "about.database": "Database",
      "about.config": "Configuration",
      "about.language": "Language",
      "about.systemLocale": "System locale",
      "about.region": "Region",
      "about.auth": "Writes need token",
      "about.syncInterval": "Sync interval",
      "about.proxy": "Proxy",
      "about.enrichment": "Enrichment providers",
      "about.enabled": "enabled",
      "about.disabled": "disabled",
      "about.repo": "Repository",
      "about.license": "License",
      "about.safety": "Safety notes",
      "about.safetyBody": "Warden is a passive, local-first blue-team tool. It downloads public IOC feeds as inert text, stores them in a local SQLite file and never resolves, scans or visits the indicators it holds. Some feeds contain live malicious URLs — never open them. Enrichment is explicit and discloses the indicator to the provider you choose.",
      "about.repoLink": "Open the repository",
      "about.shortcuts": "Keyboard shortcuts",
      "about.shortcutLookup": "Focus the triage search",
      "about.shortcutViews": "Switch views",
      "about.shortcutRefresh": "Refresh the current view",
      "about.shortcutHelp": "Show this dialog",
      "about.shortcutClose": "Close dialogs and drawers",
      "about.showShortcuts": "Show shortcuts",

      "toast.syncDone": "Sync finished: {new} new, {dupes} duplicates",
      "toast.syncFail": "Sync failed: {error}",
      "toast.syncRunning": "A sync is already running",
      "toast.error": "Request failed: {error}",
      "toast.token": "This server needs an API token. Add it under Feeds.",
      "toast.copied": "Copied to clipboard",
      "toast.tokenSaved": "Token stored for this tab"
    },

    "zh-CN": {
      "a11y.skip": "跳到正文",
      "a11y.primaryNav": "主导航",
      "a11y.toggleNav": "切换导航菜单",
      "app.tagline": "本地优先的蓝队威胁情报工作台",
      "app.regionTitle": "情报源投递区域",
      "app.regionGlobal": "全球",
      "app.regionCN": "中国大陆",
      "app.loading": "加载中",
      "app.offline": "离线",

      "lang.switchLabel": "语言",
      "lang.auto": "自动",
      "lang.autoHint": "自动跟随系统语言",
      "lang.en": "English (en)",
      "lang.zh": "简体中文 (zh-CN)",
      "lang.modeAuto": "{lang} · 自动",

      "nav.dashboard": "仪表盘",
      "nav.lookup": "情报查询",
      "nav.clusters": "模式聚类",
      "nav.feeds": "数据源",
      "nav.about": "关于",

      "common.retry": "重试",
      "common.refresh": "刷新",
      "common.refreshing": "刷新中…",
      "common.copy": "复制",
      "common.copied": "已复制到剪贴板",
      "common.close": "关闭",
      "common.error": "出错了",
      "common.never": "从未",
      "common.lastUpdated": "更新于 {time}",
      "common.empty": "暂无数据",

      "dash.title": "仪表盘",
      "dash.subtitle": "本地情报库健康度、数据源状态，以及数据里隐藏的攻击模式。",
      "dash.total": "指标总数",
      "dash.totalHint": "{feeds} 个数据源 · 占用 {size}",
      "dash.new": "上次新增",
      "dash.newHint": "忽略重复 {dupes} 条",
      "dash.dupes": "累计去重",
      "dash.dupesHint": "累计观测 {observations} 次",
      "dash.feedHealth": "健康数据源",
      "dash.feedHealthHint": "{unconfigured} 个缺少 Auth-Key",
      "dash.byType": "类型分布",
      "dash.families": "主要恶意家族",
      "dash.sources": "数据源贡献",
      "dash.lastSync": "上次同步",
      "dash.noSync": "还没有同步记录。先执行一次同步来填充情报库。",
      "dash.topClusters": "重点模式聚类",
      "dash.viewAll": "查看全部",
      "dash.syncMode": "模式",
      "dash.duration": "耗时",
      "dash.feedsOk": "数据源",
      "dash.observations": "观测次数",
      "dash.domains": "注册域",
      "dash.subnets": "/24 网段",
      "dash.paths": "URI 路径",
      "dash.syncNow": "同步数据源",

      "lookup.title": "指标研判",
      "lookup.subtitle": "粘贴 URL、域名、IP、哈希、CVE 或整段原始日志。解武装格式（hxxp、[.]）可直接识别。",
      "lookup.placeholder": "hxxp://evil[.]example/gate.php\n47.98.12.34\nCVE-2021-44228",
      "lookup.submit": "查询",
      "lookup.hint": "任意界面按 / 可跳到此处。情报库在本地，除非你主动做富化，否则不会发出任何请求。",
      "lookup.normalized": "归一化结果",
      "lookup.matches": "精确命中",
      "lookup.noMatches": "本地情报库中没有精确命中。",
      "lookup.patterns": "模式证据",
      "lookup.enrich": "被动富化",
      "lookup.enrichTitle": "被动情报富化",
      "lookup.enrichPrivacy": "富化会把该指标发送给所选的第三方提供方。Warden 自身不会解析或访问该指标。",
      "lookup.enrichRunning": "正在查询提供方…",
      "lookup.enrichDisabled": "该提供方未配置。在 config.yaml 中填入凭据后启用。",
      "lookup.multiTitle": "发现 {count} 个指标",
      "lookup.sources": "来源",
      "lookup.score": "评分",
      "lookup.firstSeen": "首次出现",
      "lookup.lastSeen": "最后出现",
      "lookup.family": "家族",
      "lookup.type": "类型",
      "lookup.rootDomain": "注册域",
      "lookup.prefix": "/24 网段",
      "lookup.path": "URI 路径",
      "lookup.copy": "复制值",
      "lookup.took": "耗时",
      "lookup.indicator": "指标",

      "clusters.title": "模式聚类",
      "clusters.subtitle": "攻击者会轮换子域、IP 与主机名，但下面这些聚类能穿透轮换。",
      "clusters.rootDomain": "注册域",
      "clusters.subnet": "/24 网段",
      "clusters.path": "URI 路径",
      "clusters.hintRoot": "共享注册域的指标——可识别子域轮换。",
      "clusters.hintSubnet": "同一 /24 网段内的指标——可识别 VPS 邻址轮换。",
      "clusters.hintPath": "不同主机复用同一 URI 路径——钓鱼模板与 C2 信标。",
      "clusters.filter": "过滤",
      "clusters.filterPlaceholder": "按键、来源或样本过滤",
      "clusters.limit": "行数",
      "clusters.empty": "还没有聚类结果。请先同步数据源。",
      "clusters.sources": "来源",
      "clusters.samples": "样本",
      "clusters.count": "数量",
      "clusters.score": "评分",
      "clusters.level": "等级",
      "clusters.key": "聚类键",
      "clusters.rank": "#",

      "feeds.title": "数据源",
      "feeds.subtitle": "汇入本地情报库的公开 OSINT 源。全程被动，Warden 不会访问它们。",
      "feeds.syncNow": "立即同步",
      "feeds.syncing": "同步中…",
      "feeds.syncStarted": "同步已启动",
      "feeds.syncRunning": "已有同步任务在运行",
      "feeds.syncFailed": "同步失败",
      "feeds.syncDone": "同步完成：新增 {new}，去重 {dupes}",
      "feeds.name": "数据源",
      "feeds.status": "状态",
      "feeds.items": "条目",
      "feeds.new": "新增",
      "feeds.dupes": "去重",
      "feeds.lastSuccess": "上次成功",
      "feeds.details": "数据源详情",
      "feeds.url": "上游地址",
      "feeds.resolvedUrl": "上次实际地址",
      "feeds.format": "格式",
      "feeds.category": "类别",
      "feeds.region": "区域",
      "feeds.requiresKey": "Auth-Key",
      "feeds.hint": "数据源在 config.yaml 中配置（feeds.disabled、feeds.extra）。abuse.ch 导出需要免费 Auth-Key：设置 WARDEN_ABUSECH_AUTH_KEY。",
      "feeds.export": "导出",
      "feeds.exportJson": "JSON",
      "feeds.exportCsv": "CSV",
      "feeds.exportStix": "STIX 2.1",
      "feeds.never": "从未",
      "feeds.error": "上次错误",
      "feeds.token": "API 令牌",
      "feeds.tokenHint": "该服务要求同步/富化携带 Bearer 令牌，令牌只保存在当前浏览器标签页。",
      "feeds.tokenSave": "保存令牌",
      "feeds.tokenClear": "清除",
      "feeds.view": "详情",

      "status.ok": "正常",
      "status.error": "错误",
      "status.running": "运行中",
      "status.pending": "等待",
      "status.unconfigured": "缺少 Auth-Key",
      "status.disabled": "已禁用",
      "status.not_modified": "无变化",

      "risk.critical": "严重",
      "risk.high": "高危",
      "risk.medium": "中危",
      "risk.low": "低危",
      "risk.info": "提示",
      "risk.unknown": "未知",

      "sync.mode.manual": "手动",
      "sync.mode.startup": "启动",
      "sync.mode.schedule": "定时",
      "sync.mode.dry_run": "试运行",

      "category.phishing": "钓鱼",
      "category.malware": "恶意软件",
      "category.c2": "C2 控制端",
      "category.brute-force": "暴力破解",
      "category.vulnerability": "漏洞利用",
      "category.compromised-host": "失陷主机",
      "category.custom": "自定义",

      "about.title": "关于",
      "about.subtitle": "本工作台的构建信息、运行配置与安全说明。",
      "about.runtime": "运行状态",
      "about.version": "版本",
      "about.go": "Go",
      "about.os": "平台",
      "about.commit": "提交",
      "about.built": "构建时间",
      "about.database": "数据库",
      "about.config": "配置",
      "about.language": "语言",
      "about.systemLocale": "系统区域",
      "about.region": "区域",
      "about.auth": "写接口需要令牌",
      "about.syncInterval": "同步间隔",
      "about.proxy": "代理",
      "about.enrichment": "富化提供方",
      "about.enabled": "已启用",
      "about.disabled": "未启用",
      "about.repo": "仓库",
      "about.license": "许可证",
      "about.safety": "安全说明",
      "about.safetyBody": "Warden 是本地优先的被动蓝队工具。它把公开 IOC 情报源当作惰性文本下载，存入本地 SQLite，绝不会解析、扫描或访问库中指标。部分情报源包含仍在活跃的恶意 URL——切勿打开。富化是显式动作，会把指标发送给你选择的提供方。",
      "about.repoLink": "打开仓库",
      "about.shortcuts": "键盘快捷键",
      "about.shortcutLookup": "聚焦研判搜索框",
      "about.shortcutViews": "切换视图",
      "about.shortcutRefresh": "刷新当前视图",
      "about.shortcutHelp": "显示此对话框",
      "about.shortcutClose": "关闭对话框与抽屉",
      "about.showShortcuts": "查看快捷键",

      "toast.syncDone": "同步完成：新增 {new}，去重 {dupes}",
      "toast.syncFail": "同步失败：{error}",
      "toast.syncRunning": "已有同步任务在运行",
      "toast.error": "请求失败：{error}",
      "toast.token": "该服务需要 API 令牌，请在「数据源」页填写。",
      "toast.copied": "已复制到剪贴板",
      "toast.tokenSaved": "令牌已保存到当前标签页"
    }
  };

  const VIEWS = ["dashboard", "lookup", "clusters", "feeds", "about"];
  const VIEW_KEYS = {
    dashboard: "nav.dashboard",
    lookup: "nav.lookup",
    clusters: "nav.clusters",
    feeds: "nav.feeds",
    about: "nav.about"
  };

  const initialLang = resolveLanguageState();

  const state = {
    langMode: initialLang.mode,
    lang: initialLang.lang,
    view: "dashboard",
    controller: null,
    refreshTimer: null,
    healthTimer: null,
    syncTimer: null,
    lastUpdated: null,
    config: null,
    version: null,
    clusters: { kind: "root_domain", limit: 25, filter: "" },
    lookup: { previous: "", lastResult: null }
  };

  /* ------------------------------------------------------------ helpers */
  function normalizeLanguage(raw) {
    if (!raw || typeof raw !== "string") return "";
    const cleaned = raw.trim().toLowerCase().replace(/_/g, "-").split("@")[0].split(".")[0];
    if (!cleaned || cleaned === "auto") return "";
    if (cleaned === "zh" || cleaned.indexOf("zh-") === 0 || cleaned === "cn" || cleaned === "chinese") return "zh-CN";
    if (cleaned === "en" || cleaned.indexOf("en-") === 0 || cleaned === "english") return "en";
    return "";
  }

  function detectSystemLanguage() {
    const candidates = [];
    if (Array.isArray(navigator.languages)) {
      navigator.languages.forEach(function (item) { candidates.push(item); });
    }
    if (navigator.language) candidates.push(navigator.language);

    for (let index = 0; index < candidates.length; index++) {
      const parsed = normalizeLanguage(candidates[index]);
      if (parsed && I18N[parsed]) return parsed;
    }

    const serverLang = normalizeLanguage(document.documentElement.dataset.serverLang || "");
    if (serverLang && I18N[serverLang]) return serverLang;

    return "en";
  }

  function resolveLanguageState() {
    // 1. ?lang=en / ?lang=zh / ?lang=zh-CN / ?lang=auto on the URL wins.
    const forced = new URLSearchParams(window.location.search).get("lang");
    if (forced) {
      if (forced.trim().toLowerCase() === "auto") {
        return { mode: "auto", lang: detectSystemLanguage() };
      }
      const parsedForced = normalizeLanguage(forced);
      if (parsedForced && I18N[parsedForced]) return { mode: parsedForced, lang: parsedForced };
    }

    // 2. Explicit user selection stored in localStorage.
    const stored = localStorage.getItem("warden.lang");
    if (stored) {
      if (stored.trim().toLowerCase() === "auto") {
        return { mode: "auto", lang: detectSystemLanguage() };
      }
      const parsedStored = normalizeLanguage(stored);
      if (parsedStored && I18N[parsedStored]) return { mode: parsedStored, lang: parsedStored };
    }

    // 3. Server config explicitly pinned to en or zh-CN (not "auto").
    const configLang = normalizeLanguage(document.documentElement.dataset.configLang || "");
    if (configLang && I18N[configLang]) {
      return { mode: configLang, lang: configLang };
    }

    // 4. Automatic system/browser locale detection.
    return { mode: "auto", lang: detectSystemLanguage() };
  }

  function syncModeLabel(mode) {
    if (!mode) return "—";
    const key = "sync.mode." + String(mode).toLowerCase().replace(/-/g, "_");
    const label = t(key);
    return label === key ? String(mode) : label;
  }

  function patternKindLabel(kind) {
    switch (kind) {
      case "root_domain": return t("clusters.rootDomain");
      case "ip_prefix_24": return t("clusters.subnet");
      case "url_path": return t("clusters.path");
      default: return String(kind || "—");
    }
  }

  function regionLabel(region) {
    return String(region || "").toLowerCase() === "cn" ? t("app.regionCN") : t("app.regionGlobal");
  }

  function categoryLabel(category) {
    if (!category) return "—";
    const key = "category." + String(category).toLowerCase();
    const label = t(key);
    return label === key ? String(category) : label;
  }

  function languageDisplayLabel(lang, mode) {
    const base = lang === "zh-CN" ? t("lang.zh") : t("lang.en");
    if (mode === "auto") return t("lang.modeAuto", { lang: base });
    return base;
  }

  function t(key, vars) {
    const table = I18N[state.lang] || I18N.en;
    let text = table[key];
    if (text === undefined) text = I18N.en[key];
    if (text === undefined) return key;
    if (vars) {
      Object.keys(vars).forEach(function (name) {
        text = text.split("{" + name + "}").join(String(vars[name]));
      });
    }
    return text;
  }

  function el(tag, props) {
    const node = document.createElement(tag);
    props = props || {};
    Object.keys(props).forEach(function (key) {
      const value = props[key];
      if (value === null || value === undefined || value === false) return;
      if (key === "class") { node.className = value; return; }
      if (key === "text") { node.textContent = value; return; }
      if (key === "dataset") { Object.assign(node.dataset, value); return; }
      if (key.indexOf("on") === 0 && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
        return;
      }
      if (key === "value") { node.value = value; return; }
      if (key === "checked") { node.checked = !!value; return; }
      node.setAttribute(key, value === true ? "" : String(value));
    });

    for (let index = 2; index < arguments.length; index++) {
      append(node, arguments[index]);
    }

    return node;
  }

  function append(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (item) { append(node, item); }); return; }
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function num(value) {
    const parsed = Number(value);
    if (!isFinite(parsed)) return "0";
    return new Intl.NumberFormat(state.lang).format(parsed);
  }

  function pct(part, total) {
    if (!total) return 0;
    return Math.max(0, Math.min(100, Math.round((part / total) * 100)));
  }

  function dateTime(iso) {
    if (!iso) return t("common.never");
    const date = new Date(iso);
    if (isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(state.lang, { dateStyle: "medium", timeStyle: "short" }).format(date);
  }

  function relTime(iso) {
    if (!iso) return t("common.never");
    const date = new Date(iso);
    if (isNaN(date.getTime())) return "—";
    const deltaSeconds = Math.round((date.getTime() - Date.now()) / 1000);
    const formatter = new Intl.RelativeTimeFormat(state.lang, { numeric: "auto" });
    const units = [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];
    for (let index = 0; index < units.length; index++) {
      const unit = units[index][0];
      const size = units[index][1];
      if (Math.abs(deltaSeconds) >= size || unit === "second") {
        return formatter.format(Math.round(deltaSeconds / size), unit);
      }
    }
    return "—";
  }

  function prettyStatus(status) {
    const key = "status." + status;
    const text = t(key);
    return text === key ? String(status) : text;
  }

  function statusTone(status) {
    switch (status) {
      case "ok": return "ok";
      case "error": return "danger";
      case "running": return "info";
      case "unconfigured":
      case "disabled":
      case "not_modified": return "warn";
      default: return "neutral";
    }
  }

  function riskTone(risk) {
    switch (risk) {
      case "critical":
      case "high": return "danger";
      case "medium": return "warn";
      case "low": return "info";
      default: return "neutral";
    }
  }

  function verdictTone(verdict) {
    switch (verdict) {
      case "exact_match": return "is-exact";
      case "pattern_match": return "is-pattern";
      case "invalid": return "is-invalid";
      default: return "is-missing";
    }
  }

  function verdictPillTone(verdict) {
    switch (verdict) {
      case "exact_match": return "danger";
      case "pattern_match": return "warn";
      case "invalid": return "neutral";
      case "multi": return "accent";
      default: return "info";
    }
  }

  // Only http(s) links from API payloads may become anchors.
  function safeHref(value) {
    if (typeof value !== "string") return "";
    const trimmed = value.trim();
    return /^https?:\/\//i.test(trimmed) ? trimmed : "";
  }

  /* ------------------------------------------------------------ api */
  function ApiError(status, code, message) {
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.message = message;
  }
  ApiError.prototype = Object.create(Error.prototype);

  function apiToken() { return sessionStorage.getItem("warden.token") || ""; }

  async function api(path, options) {
    options = options || {};
    const url = new URL(path, window.location.origin);
    url.searchParams.set("lang", state.lang);

    const headers = { Accept: "application/json" };
    const token = apiToken();
    if (token) headers.Authorization = "Bearer " + token;

    let response;
    try {
      response = await fetch(url.toString(), {
        method: options.method || "GET",
        headers: headers,
        signal: options.signal
      });
    } catch (error) {
      if (error && error.name === "AbortError") throw error;
      throw new ApiError(0, "network", String(error));
    }

    const raw = await response.text();
    let payload = null;
    if (raw) {
      try { payload = JSON.parse(raw); } catch (error) { throw new ApiError(response.status, "invalid_json", raw.slice(0, 200)); }
    }

    if (!response.ok) {
      const detail = payload && payload.error ? payload.error : {};
      const message = state.lang === "zh-CN"
        ? (detail.message_zh || detail.message || response.statusText)
        : (detail.message || detail.message_zh || response.statusText);
      throw new ApiError(response.status, detail.code || "http_error", message);
    }

    return payload;
  }

  /* ------------------------------------------------------------ toast */
  function toast(message, tone) {
    const region = document.getElementById("toasts");
    const node = el("div", { class: "toast " + (tone || ""), role: "status" }, message);
    region.append(node);
    window.setTimeout(function () {
      node.style.opacity = "0";
      window.setTimeout(function () { if (node.parentNode) node.parentNode.removeChild(node); }, 200);
    }, 4200);
  }

  /* ------------------------------------------------------------ shared UI */
  function pageHead(titleKey, subtitleKey, actions, meta) {
    const head = el("header", { class: "page-head" },
      el("h2", { class: "page-title", text: t(titleKey) }),
      el("p", { class: "page-sub", text: t(subtitleKey) })
    );

    if (actions && actions.length) {
      const row = el("div", { class: "page-actions" });
      actions.forEach(function (item) { row.append(item); });
      head.append(row);
    }

    if (meta && meta.length) {
      const row = el("div", { class: "meta-line" });
      meta.forEach(function (item) { row.append(item); });
      head.append(row);
    }

    return head;
  }

  function card(titleKey, extraClass, children) {
    const box = el("section", { class: "card " + (extraClass || "") });
    if (titleKey) box.append(el("h3", { class: "card-title" }, el("span", { text: t(titleKey) })));
    (children || []).forEach(function (child) { box.append(child); });
    return box;
  }

  function pill(text, tone) { return el("span", { class: "pill " + (tone || "neutral"), text: text }); }

  function skeleton(blocks) {
    const wrap = el("div", { class: "grid" });
    for (let index = 0; index < (blocks || 4); index++) {
      wrap.append(el("div", { class: "skeleton skeleton-card" }));
    }
    return wrap;
  }

  function emptyState(titleKey, bodyKey, action) {
    const node = el("div", { class: "empty" },
      el("strong", { text: t(titleKey) }),
      el("span", { text: t(bodyKey) })
    );
    if (action) node.append(action);
    return node;
  }

  function errorState(error, retry) {
    return el("div", { class: "error-state" },
      el("strong", { text: t("common.error") }),
      el("span", { text: error && error.message ? error.message : String(error) }),
      el("button", { class: "btn", type: "button", onclick: retry }, t("common.retry"))
    );
  }

  function copyButton(value) {
    return el("button", {
      class: "copyable",
      type: "button",
      title: t("lookup.copy"),
      text: value,
      onclick: function (event) {
        event.stopPropagation();
        copyText(value);
      }
    });
  }

  function copyText(value) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(function () {
        toast(t("common.copied"), "ok");
      }).catch(function () {
        toast(t("common.copied"), "ok");
      });
      return;
    }
    toast(t("common.copied"), "ok");
  }

  function barList(items, labelOf) {
    const total = items.reduce(function (sum, item) { return sum + (item.count || 0); }, 0);
    const list = el("div", { class: "bar-list" });
    if (!items.length) { list.append(el("span", { class: "empty", text: t("common.empty") })); return list; }

    items.forEach(function (item) {
      const width = pct(item.count || 0, total);
      const fill = el("div", { class: "bar-fill" });
      fill.style.width = width + "%";

      list.append(el("div", { class: "bar-row" },
        el("span", { class: "bar-label", title: labelOf(item), text: labelOf(item) }),
        el("div", { class: "bar-track" }, fill),
        el("span", { class: "bar-value", text: num(item.count) })
      ));
    });

    return list;
  }

  function simpleList(items, labelOf) {
    const list = el("ul", { class: "list-plain" });
    if (!items.length) { list.append(el("li", { class: "list-row" }, el("span", { class: "name", text: t("common.empty") }))); return list; }

    items.forEach(function (item) {
      list.append(el("li", { class: "list-row" },
        el("span", { class: "name", title: labelOf(item), text: labelOf(item) }),
        el("span", { class: "count", text: num(item.count) })
      ));
    });

    return list;
  }

  function statusPill(status) {
    return pill(prettyStatus(status), statusTone(status));
  }

  /* ------------------------------------------------------------ dashboard */
  async function renderDashboard(root, signal) {
    const results = await Promise.all([
      api("/api/stats", { signal: signal }),
      api("/api/patterns?limit=5", { signal: signal }),
      api("/api/feeds", { signal: signal })
    ]);

    const stats = results[0];
    const patterns = results[1];
    const feedsPayload = results[2];
    const feeds = feedsPayload.feeds || [];
    const lastSync = stats.last_sync || null;

    const healthy = feeds.filter(function (feed) { return feed.status === "ok" || feed.status === "not_modified"; }).length;
    const unconfigured = feeds.filter(function (feed) { return feed.status === "unconfigured"; }).length;

    const kpis = el("div", { class: "grid kpi-grid" },
      kpiCard("dash.total", num(stats.database.ioc_count), t("dash.totalHint", {
        feeds: num(stats.database.feed_count),
        size: formatBytes(stats.database.size_bytes)
      }), "accent"),
      kpiCard("dash.new", lastSync ? num(lastSync.items_new) : "0", t("dash.newHint", {
        dupes: lastSync ? num(lastSync.duplicates) : "0"
      }), "ok"),
      kpiCard("dash.dupes", num(stats.totals ? stats.totals.duplicates : 0), t("dash.dupesHint", {
        observations: num(stats.totals ? stats.totals.observations : 0)
      }), "warn"),
      kpiCard("dash.feedHealth", healthy + " / " + feeds.length, t("dash.feedHealthHint", { unconfigured: unconfigured }), unconfigured ? "warn" : "ok")
    );

    const byType = stats.by_type || {};
    const typeItems = Object.keys(byType).map(function (key) { return { name: key, count: byType[key] }; })
      .filter(function (item) { return item.count > 0; })
      .sort(function (left, right) { return right.count - left.count; });

    const leftColumn = el("div", { class: "grid" },
      card("dash.byType", "", [barList(typeItems, function (item) { return item.name; })]),
      card("dash.topClusters", "", [clusterPreview(patterns)])
    );

    const rightColumn = el("div", { class: "grid" },
      card("dash.families", "", [simpleList(stats.by_family || [], function (item) { return item.name; })]),
      card("dash.sources", "", [simpleList(stats.by_source || [], function (item) { return item.name; })])
    );

    const feedTable = feeds.slice(0, 6).map(function (feed) {
      return el("tr", {},
        el("td", { class: "strong", text: state.lang === "zh-CN" ? (feed.label_zh || feed.label || feed.name) : (feed.label || feed.name) }),
        el("td", {}, statusPill(feed.status)),
        el("td", { class: "num", text: num(feed.items_total) }),
        el("td", { class: "num", text: num(feed.items_new) }),
        el("td", { text: feed.last_success ? relTime(feed.last_success) : t("feeds.never") })
      );
    });

    const feedSection = card("dash.feedHealth", "", [
      el("div", { class: "table-wrap" },
        el("table", { class: "data" },
          el("thead", {}, el("tr", {},
            el("th", { text: t("feeds.name") }),
            el("th", { text: t("feeds.status") }),
            el("th", { text: t("feeds.items") }),
            el("th", { text: t("feeds.new") }),
            el("th", { text: t("feeds.lastSuccess") })
          )),
          el("tbody", {}, feedTable)
        )
      ),
      el("div", { class: "page-actions" },
        el("a", { class: "btn btn-sm", href: "#/feeds" }, t("dash.viewAll")),
        el("button", {
          class: "btn btn-sm", type: "button",
          onclick: function (event) { triggerSync(event.currentTarget); }
        }, t("dash.syncNow"))
      )
    ]);

    const syncStrip = lastSync
      ? card("dash.lastSync", "", [
          el("div", { class: "meta-line" },
            el("span", { text: t("dash.syncMode") + ": " + syncModeLabel(lastSync.mode) }),
            el("span", { text: t("dash.duration") + ": " + lastSync.duration_ms + " ms" }),
            el("span", { text: t("dash.feedsOk") + ": " + lastSync.feeds_ok + " / " + lastSync.feeds_total }),
            el("span", { text: t("dash.new") + ": " + num(lastSync.items_new) }),
            el("span", { text: t("feeds.dupes") + ": " + num(lastSync.duplicates) }),
            el("span", { text: relTime(lastSync.finished_at) })
          )
        ])
      : card("dash.lastSync", "", [el("p", { class: "empty", text: t("dash.noSync") })]);

    clear(root);
    root.append(pageHead("dash.title", "dash.subtitle"), kpis,
      el("div", { class: "grid two-col" }, leftColumn, rightColumn),
      el("div", { class: "section-gap" }, feedSection),
      el("div", { class: "section-gap" }, syncStrip),
      lastUpdatedLine());
  }

  function kpiCard(titleKey, value, hint, tone) {
    return el("div", { class: "card" },
      el("div", { class: "card-title" }, el("span", { text: t(titleKey) })),
      el("div", { class: "kpi-value " + (tone || ""), text: value }),
      el("div", { class: "kpi-hint", text: hint })
    );
  }

  function clusterPreview(patterns) {
    const clusters = patterns.clusters || {};
    const groups = [
      ["dash.domains", clusters.root_domain || []],
      ["dash.subnets", clusters.ip_prefix_24 || []],
      ["dash.paths", clusters.url_path || []]
    ];

    return el("div", { class: "grid" }, groups.map(function (group) {
      const rows = (group[1] || []).slice(0, 3).map(function (cluster) {
        return el("button", {
          class: "copyable",
          type: "button",
          text: cluster.key,
          title: cluster.key,
          onclick: function () { goLookup(cluster.key); }
        });
      });

      return el("div", {},
        el("div", { class: "meta-line" }, el("span", { text: t(group[0]) })),
        el("ul", { class: "list-plain" }, rows.map(function (row) { return el("li", { class: "list-row" }, row); }))
      );
    }));
  }

  function lastUpdatedLine() {
    if (!state.lastUpdated) return el("span");
    return el("p", { class: "meta-line", text: t("common.lastUpdated", { time: dateTime(state.lastUpdated.toISOString()) }) });
  }

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return value + " B";
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let size = value;
    let index = -1;
    while (size >= 1024 && index < units.length - 1) { size /= 1024; index++; }
    return size.toFixed(1) + " " + units[index];
  }

  /* ------------------------------------------------------------ lookup */
  function goLookup(value) {
    state.lookup.pending = value;
    if (state.view !== "lookup") { window.location.hash = "#/lookup"; return; }
    const input = document.getElementById("lookup-input");
    if (input) { input.value = value; input.focus(); }
  }

  async function renderLookup(root, signal) {
    clear(root);

    const input = el("textarea", {
      class: "textarea",
      id: "lookup-input",
      rows: "4",
      placeholder: t("lookup.placeholder"),
      spellcheck: "false"
    });

    const deepLink = hashQuery("q");

    if (deepLink) { input.value = deepLink; state.lookup.pending = ""; }
    else if (state.lookup.pending) { input.value = state.lookup.pending; state.lookup.pending = ""; }
    else if (state.lookup.previous) { input.value = state.lookup.previous; }

    const button = el("button", { class: "btn btn-primary", type: "submit" }, t("lookup.submit"));
    const form = el("form", { class: "search-row" }, input, button);
    const resultBox = el("div", { id: "lookup-result" });

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      runLookup(input.value, resultBox, button);
    });

    input.addEventListener("keydown", function (event) {
      if (event.key !== "Enter") return;
      if (event.ctrlKey || event.metaKey || !event.shiftKey) {
        event.preventDefault();
        runLookup(input.value, resultBox, button);
      }
    });

    root.append(
      pageHead("lookup.title", "lookup.subtitle", [], [el("span", { text: t("lookup.hint") })]),
      form,
      resultBox
    );

    if (deepLink) {
      runLookup(deepLink, resultBox, button);
    } else if (state.lookup.lastResult) {
      paintLookupResult(resultBox, state.lookup.lastResult);
    } else if (state.lookup.previous) {
      runLookup(state.lookup.previous, resultBox, button);
    }

    input.focus();
  }

  async function runLookup(query, target, button) {
    const trimmed = (query || "").trim();
    if (!trimmed) return;

    state.lookup.previous = trimmed;
    if (window.location.hash.indexOf("#/lookup") === 0) {
      history.replaceState(null, "", "#/lookup?q=" + encodeURIComponent(trimmed));
    }
    clear(target);
    target.append(el("div", { class: "skeleton skeleton-lg" }));

    button.disabled = true;

    try {
      const result = await api("/api/lookup?q=" + encodeURIComponent(trimmed));
      state.lookup.lastResult = result;
      paintLookupResult(target, result);
    } catch (error) {
      clear(target);
      target.append(errorState(error, function () { runLookup(trimmed, target, button); }));
    } finally {
      button.disabled = false;
    }
  }

  function paintLookupResult(target, result) {
    clear(target);

    if (result.multi && Array.isArray(result.results)) {
      const list = el("div", { class: "grid" });
      list.append(el("h3", { class: "card-title", text: t("lookup.multiTitle", { count: result.count }) }));

      result.results.forEach(function (item) {
        const row = verdictRow(item, function () { expandVerdict(item, list); });
        list.append(row);
      });

      target.append(list);
      return;
    }

    target.append(verdictDetails(result));
  }

  function verdictRow(verdict, onExpand) {
    return el("button", {
      class: "card result-row",
      type: "button",
      onclick: onExpand
    },
      pill(verdict.verdict_label || verdict.verdict, verdictPillTone(verdict.verdict)),
      el("span", { class: "mono", text: verdict.normalized || verdict.query }),
      el("span", { class: "meta-line ml-auto", text: t("lookup.score") + " " + (verdict.score || 0) })
    );
  }

  function expandVerdict(verdict, container) {
    const existing = container.querySelector(".verdict-expanded");
    if (existing) existing.remove();
    const details = verdictDetails(verdict);
    details.classList.add("verdict-expanded");
    container.append(details);
    details.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function verdictDetails(verdict) {
    const wrapper = el("div", {});
    const tone = verdictTone(verdict.verdict);

    const summary = el("div", { class: "verdict " + tone },
      el("div", {},
        el("div", { class: "verdict-badge", text: verdict.verdict_label || verdict.verdict }),
        el("div", { class: "verdict-summary", text: verdict.summary || "" }),
        metaChips(verdict)
      ),
      el("div", { class: "verdict-side" },
        el("div", { class: "score" }, num(verdict.score), el("small", { text: " / 100" })),
        pill(t("risk." + (verdict.risk || "unknown")), riskTone(verdict.risk))
      )
    );

    wrapper.append(summary);

    if (verdict.normalized && verdict.normalized !== verdict.query) {
      wrapper.append(el("div", { class: "meta-chips" },
        el("span", { class: "chip" }, el("b", { text: t("lookup.normalized") }), copyButton(verdict.normalized))
      ));
    }

    if (verdict.matches && verdict.matches.length) {
      wrapper.append(card("lookup.matches", "", [matchesTable(verdict.matches)]));
    } else if (verdict.verdict !== "invalid") {
      wrapper.append(card("lookup.matches", "", [el("p", { class: "empty", text: t("lookup.noMatches") })]));
    }

    if (verdict.patterns && verdict.patterns.length) {
      const grid = el("div", { class: "pattern-grid" });
      verdict.patterns.forEach(function (hit) {
        grid.append(el("div", { class: "pattern-card" },
          el("div", { class: "pattern-head" },
            pill(patternKindLabel(hit.kind), "accent"),
            el("span", { class: "mono", text: (hit.count || 0) + "×" })
          ),
          el("div", { class: "pattern-detail", text: hit.detail || hit.value }),
          el("ul", { class: "pattern-samples" }, (hit.samples || []).map(function (sample) {
            return el("li", { text: sample });
          }))
        ));
      });
      wrapper.append(card("lookup.patterns", "", [grid]));
    }

    if (verdict.notes && verdict.notes.length) {
      wrapper.append(el("ul", { class: "note-list" }, verdict.notes.map(function (note) {
        return el("li", { text: note });
      })));
    }

    const target = verdict.normalized || verdict.query;
    if (target && verdict.verdict !== "invalid") {
      wrapper.append(el("div", { class: "page-actions" },
        el("button", {
          class: "btn",
          type: "button",
          onclick: function (event) { runEnrichment(target, wrapper, event.currentTarget); }
        }, t("lookup.enrich")),
        el("span", { class: "meta-line", text: t("lookup.took") + " " + (verdict.took_ms || 0) + " ms" })
      ));

      wrapper.append(el("div", { class: "privacy-note" }, t("lookup.enrichPrivacy")));
    }

    return wrapper;
  }

  function metaChips(verdict) {
    const chips = el("div", { class: "meta-chips" });
    const meta = verdict.indicator || {};

    chips.append(chip("lookup.type", verdict.type || "—"));

    if (meta.root_domain) chips.append(chip("lookup.rootDomain", meta.root_domain));
    if (meta.ip_prefix_24) chips.append(chip("lookup.prefix", meta.ip_prefix_24));
    if (meta.url_path) chips.append(chip("lookup.path", meta.url_path));

    return chips;
  }

  function chip(labelKey, value) {
    return el("span", { class: "chip" },
      el("b", { text: t(labelKey) }),
      el("span", { class: "value", text: value })
    );
  }

  function matchesTable(matches) {
    const rows = matches.map(function (match) {
      return el("tr", {},
        el("td", { class: "strong" }, copyButton(match.value)),
        el("td", { text: match.malware_family || "—" }),
        el("td", {}, (match.sources || []).slice(0, 4).map(function (source) {
          return el("span", { class: "tag", text: source });
        })),
        el("td", { class: "num", text: num(match.source_count) }),
        el("td", { text: dateTime(match.first_seen) }),
        el("td", { text: dateTime(match.last_seen) })
      );
    });

    return el("div", { class: "table-wrap" },
      el("table", { class: "data" },
        el("thead", {}, el("tr", {},
          el("th", { text: t("lookup.indicator") }),
          el("th", { text: t("lookup.family") }),
          el("th", { text: t("lookup.sources") }),
          el("th", { text: "×" }),
          el("th", { text: t("lookup.firstSeen") }),
          el("th", { text: t("lookup.lastSeen") })
        )),
        el("tbody", {}, rows)
      )
    );
  }

  async function runEnrichment(target, container, button) {
    button.disabled = true;
    const panel = el("div", { class: "enrich-panel" },
      el("div", { class: "card-title" }, el("span", { text: t("lookup.enrichTitle") })),
      el("div", { class: "skeleton skeleton-sm" })
    );
    container.append(panel);

    try {
      const report = await api("/api/enrich?target=" + encodeURIComponent(target));
      clear(panel);
      panel.append(el("div", { class: "card-title" }, el("span", { text: t("lookup.enrichTitle") })));

      const grid = el("div", { class: "provider-grid" });

      (report.providers || []).forEach(function (provider) {
        const status = provider.status;
        const tone = status === "ok" ? "ok" : status === "disabled" ? "warn" : "danger";
        const body = el("div", {});

        if (status === "ok" && provider.data) {
          body.append(kvGrid(provider.data));
        } else if (status === "disabled") {
          body.append(el("p", { class: "pattern-detail", text: t("lookup.enrichDisabled") }));
        } else {
          body.append(el("p", { class: "pattern-detail", text: provider.error || t("common.error") }));
        }

        grid.append(el("div", { class: "provider-card" },
          el("div", { class: "provider-head" },
            el("span", { text: provider.name }),
            pill(prettyStatus(status), tone)
          ),
          body,
          provider.docs && safeHref(provider.docs)
            ? el("a", { href: safeHref(provider.docs), target: "_blank", rel: "noreferrer noopener", text: provider.docs })
            : null
        ));
      });

      panel.append(grid);
      panel.append(el("div", { class: "privacy-note" }, t("lookup.enrichPrivacy")));
    } catch (error) {
      clear(panel);
      panel.append(errorState(error, function () { runEnrichment(target, container, button); }));
    } finally {
      button.disabled = false;
    }
  }

  function kvGrid(data) {
    const list = el("dl", { class: "kv" });
    Object.keys(data).slice(0, 12).forEach(function (key) {
      const value = data[key];
      if (value === null || value === undefined) return;
      const rendered = Array.isArray(value) ? value.join(", ") : (typeof value === "object" ? JSON.stringify(value) : String(value));
      list.append(el("dt", { text: key }), el("dd", { text: rendered }));
    });
    return list;
  }

  /* ------------------------------------------------------------ clusters */
  async function renderClusters(root, signal) {
    const payload = await api("/api/patterns?limit=" + state.clusters.limit, { signal: signal });
    const clusters = payload.clusters || {};

    const tabs = el("div", { class: "segmented", role: "tablist" });
    const kinds = [
      ["root_domain", "clusters.rootDomain", "clusters.hintRoot"],
      ["ip_prefix_24", "clusters.subnet", "clusters.hintSubnet"],
      ["url_path", "clusters.path", "clusters.hintPath"]
    ];

    kinds.forEach(function (entry) {
      tabs.append(el("button", {
        class: state.clusters.kind === entry[0] ? "is-active" : "",
        type: "button",
        role: "tab",
        "aria-selected": state.clusters.kind === entry[0] ? "true" : "false",
        text: t(entry[1]),
        onclick: function () { state.clusters.kind = entry[0]; render(); }
      }));
    });

    const filter = el("input", {
      class: "input",
      type: "search",
      placeholder: t("clusters.filterPlaceholder"),
      value: state.clusters.filter,
      oninput: function (event) {
        state.clusters.filter = event.currentTarget.value;
        paintClusterTable(tableHost);
      }
    });

    const limit = el("select", {
      class: "select",
      onchange: function (event) { state.clusters.limit = Number(event.currentTarget.value); render(); }
    }, [25, 50, 100, 250].map(function (value) {
      return el("option", { value: String(value), selected: value === state.clusters.limit }, String(value));
    }));

    const tableHost = el("div", {});
    const activeKind = state.clusters.kind;
    const hint = kinds.filter(function (entry) { return entry[0] === activeKind; })[0];

    clear(root);
    root.append(
      pageHead("clusters.title", "clusters.subtitle", [], [el("span", { text: t(hint[2]) })]),
      el("div", { class: "filter-row" }, tabs,
        el("div", { class: "filter-row-right" },
          filter,
          el("label", { class: "field field-inline" },
            el("span", { text: t("clusters.limit") }),
            limit
          )
        )
      ),
      tableHost
    );

    function paintClusterTable(host) {
      const items = (clusters[activeKind] || []).filter(function (cluster) {
        if (!state.clusters.filter) return true;
        const haystack = [cluster.key].concat(cluster.sources || [], cluster.samples || []).join(" ").toLowerCase();
        return haystack.indexOf(state.clusters.filter.toLowerCase()) >= 0;
      });

      clear(host);

      if (!items.length) {
        host.append(emptyState("clusters.empty", activeKind === "root_domain" ? "clusters.hintRoot" : activeKind === "ip_prefix_24" ? "clusters.hintSubnet" : "clusters.hintPath"));
        return;
      }

      const rows = items.map(function (cluster, index) {
        return el("tr", {},
          el("td", { class: "num", text: String(index + 1) }),
          el("td", { class: "strong cluster-key" }, copyButton(cluster.key)),
          el("td", { class: "num", text: num(cluster.count) }),
          el("td", { class: "num", text: String(cluster.score || 0) }),
          el("td", {}, pill(t("risk." + (cluster.level || "unknown")), riskTone(cluster.level))),
          el("td", {}, (cluster.sources || []).map(function (source) { return el("span", { class: "tag", text: source }); })),
          el("td", {}, (cluster.samples || []).slice(0, 2).map(function (sample) {
            return el("div", { class: "mono sample-line", title: sample, text: sample });
          }))
        );
      });

      host.append(el("div", { class: "table-wrap" },
        el("table", { class: "data" },
          el("thead", {}, el("tr", {},
            el("th", { text: t("clusters.rank") }),
            el("th", { text: t("clusters.key") }),
            el("th", { class: "num", text: t("clusters.count") }),
            el("th", { class: "num", text: t("clusters.score") }),
            el("th", { text: t("clusters.level") }),
            el("th", { text: t("clusters.sources") }),
            el("th", { text: t("clusters.samples") })
          )),
          el("tbody", {}, rows)
        )
      ));
    }

    paintClusterTable(tableHost);
  }

  /* ------------------------------------------------------------ feeds */
  async function renderFeeds(root, signal) {
    const results = await Promise.all([
      api("/api/feeds", { signal: signal }),
      api("/api/config", { signal: signal })
    ]);

    const feeds = results[0].feeds || [];
    const config = results[1];
    state.config = config;

    const syncButton = el("button", {
      class: "btn btn-primary",
      type: "button",
      onclick: function (event) { triggerSync(event.currentTarget); }
    }, t("feeds.syncNow"));

    const actions = [syncButton];

    if (config.auth_enabled) {
      const tokenInput = el("input", {
        class: "input",
        type: "password",
        placeholder: t("feeds.token"),
        value: apiToken(),
        autocomplete: "off"
      });

      actions.push(el("div", { class: "page-actions" },
        tokenInput,
        el("button", {
          class: "btn btn-sm", type: "button",
          onclick: function () { saveToken(tokenInput.value); }
        }, t("feeds.tokenSave")),
        el("button", {
          class: "btn btn-sm btn-ghost", type: "button",
          onclick: function () { saveToken(""); }
        }, t("feeds.tokenClear"))
      ));
    }

    const rows = feeds.map(function (feed) {
      const label = state.lang === "zh-CN" ? (feed.label_zh || feed.label || feed.name) : (feed.label || feed.name);

      return el("tr", {
        class: "row-clickable",
        tabindex: "0",
        onclick: function () { openDrawer(feed); },
        onkeydown: function (event) { if (event.key === "Enter") openDrawer(feed); }
      },
        el("td", { class: "strong", text: label }),
        el("td", { text: categoryLabel(feed.category) }),
        el("td", {}, statusPill(feed.status)),
        el("td", { class: "num", text: num(feed.items_total) }),
        el("td", { class: "num", text: num(feed.items_new) }),
        el("td", { class: "num", text: num(feed.duplicates) }),
        el("td", { text: feed.last_success ? relTime(feed.last_success) : t("feeds.never") }),
        el("td", { class: "actions", text: t("feeds.view") })
      );
    });

    const lastSync = results[0].last_sync;

    clear(root);
    root.append(
      pageHead("feeds.title", "feeds.subtitle", actions, [
        el("span", { text: config.region === "cn" ? t("app.regionCN") : t("app.regionGlobal") }),
        lastSync ? el("span", { text: t("dash.lastSync") + ": " + relTime(lastSync.finished_at) }) : el("span")
      ]),
      el("div", { class: "card" },
        el("div", { class: "table-wrap" },
          el("table", { class: "data" },
            el("thead", {}, el("tr", {},
              el("th", { text: t("feeds.name") }),
              el("th", { text: t("feeds.category") }),
              el("th", { text: t("feeds.status") }),
              el("th", { text: t("feeds.items") }),
              el("th", { text: t("feeds.new") }),
              el("th", { text: t("feeds.dupes") }),
              el("th", { text: t("feeds.lastSuccess") }),
              el("th", { text: "" })
            )),
            el("tbody", {}, rows)
          )
        )
      ),
      el("div", { class: "page-actions section-gap" },
        el("span", { class: "meta-line", text: t("feeds.export") }),
        el("a", { class: "btn btn-sm", href: "/api/export?format=json" }, t("feeds.exportJson")),
        el("a", { class: "btn btn-sm", href: "/api/export?format=csv" }, t("feeds.exportCsv")),
        el("a", { class: "btn btn-sm", href: "/api/export?format=stix2" }, t("feeds.exportStix"))
      ),
      el("p", { class: "meta-line", text: t("feeds.hint") }),
      config.auth_enabled ? el("p", { class: "meta-line", text: t("feeds.tokenHint") }) : el("span")
    );
  }

  function saveToken(value) {
    if (value) {
      sessionStorage.setItem("warden.token", value);
      toast(t("toast.tokenSaved"), "ok");
    } else {
      sessionStorage.removeItem("warden.token");
    }
    render();
  }

  function openDrawer(feed) {
    const drawer = document.getElementById("drawer");
    const body = document.getElementById("drawer-body");
    const title = document.getElementById("drawer-title");

    const label = state.lang === "zh-CN" ? (feed.label_zh || feed.label || feed.name) : (feed.label || feed.name);

    title.textContent = label;
    clear(body);

    body.append(
      el("div", { class: "meta-chips" },
        chip("feeds.status", prettyStatus(feed.status)),
        chip("feeds.region", regionLabel(feed.region)),
        chip("feeds.format", feed.format),
        chip("feeds.category", categoryLabel(feed.category))
      ),
      kvRows([
        ["feeds.name", label],
        ["feeds.url", feed.url],
        ["feeds.resolvedUrl", feed.resolved_url || "—"],
        ["feeds.items", num(feed.items_total)],
        ["feeds.new", num(feed.items_new)],
        ["feeds.dupes", num(feed.duplicates)],
        ["feeds.lastSuccess", feed.last_success ? dateTime(feed.last_success) : t("feeds.never")],
        ["feeds.error", feed.error || "—"]
      ]),
      el("p", { class: "meta-line", text: t("feeds.hint") })
    );

    drawer.hidden = false;
    document.getElementById("drawer-close").focus();
  }

  function kvRows(rows) {
    return el("dl", { class: "kv" }, rows.map(function (row) {
      return [el("dt", { text: row[0] === undefined ? "" : t(row[0]) }), el("dd", { text: String(row[1]) })];
    }));
  }

  /* ------------------------------------------------------------ sync */
  async function triggerSync(button) {
    if (button) { button.disabled = true; }

    try {
      const payload = await api("/api/sync", { method: "POST" });
      toast(t("feeds.syncStarted"), "ok");
      pollSync();
      if (payload && payload.started === false) toast(t("feeds.syncRunning"), "warn");
    } catch (error) {
      if (error.status === 409) toast(t("toast.syncRunning"), "warn");
      else if (error.status === 401) toast(t("toast.token"), "warn");
      else toast(t("toast.syncFail", { error: error.message }), "error");
    } finally {
      if (button) { button.disabled = false; }
    }
  }

  function pollSync() {
    if (state.syncTimer) window.clearInterval(state.syncTimer);

    const started = Date.now();

    state.syncTimer = window.setInterval(async function () {
      if (Date.now() - started > 180000) {
        window.clearInterval(state.syncTimer);
        state.syncTimer = null;
        return;
      }

      try {
        const payload = await api("/api/feeds");
        const feeds = payload.feeds || [];
        const running = feeds.some(function (feed) { return feed.status === "running"; });

        if (!running) {
          window.clearInterval(state.syncTimer);
          state.syncTimer = null;

          const lastSync = payload.last_sync;
          if (lastSync) {
            toast(t("toast.syncDone", { "new": num(lastSync.items_new), dupes: num(lastSync.duplicates) }), "ok");
          }

          if (state.view === "feeds" || state.view === "dashboard") render();
        }
      } catch (error) {
        window.clearInterval(state.syncTimer);
        state.syncTimer = null;
      }
    }, 2000);
  }

  /* ------------------------------------------------------------ about */
  async function renderAbout(root, signal) {
    const results = await Promise.all([
      api("/api/version", { signal: signal }),
      api("/api/config", { signal: signal }),
      api("/api/health", { signal: signal })
    ]);

    state.version = results[0];
    state.config = results[1];

    const build = results[0];
    const config = results[1];
    const health = results[2];

    const enrichment = config.enrichment || {};
    const providerRows = [
      ["shodan_internetdb", enrichment.shodan_internetdb],
      ["threatbook", enrichment.threatbook_ip],
      ["fofa", enrichment.fofa]
    ];

    clear(root);
    root.append(
      pageHead("about.title", "about.subtitle", [
        el("button", {
          class: "btn btn-sm", type: "button",
          onclick: function () { document.getElementById("shortcuts").showModal(); }
        }, t("about.showShortcuts"))
      ]),
      el("div", { class: "about-grid" },
        card("about.runtime", "", [kvRowsPlain([
          [t("about.version"), build.version || "dev"],
          [t("about.go"), build.go || "—"],
          [t("about.os"), (build.os || "—") + " / " + (build.arch || "—")],
          [t("about.commit"), build.commit || "—"],
          [t("about.built"), build.built ? dateTime(build.built) : "—"],
          [t("about.license"), build.license || "GPLv3"]
        ])]),
        card("about.config", "", [kvRowsPlain([
          [t("about.database"), health.database ? health.database.path : "—"],
          [t("about.language"), languageDisplayLabel(state.lang, state.langMode)],
          [t("about.systemLocale"), config.system_locale || navigator.language || "—"],
          [t("about.region"), regionLabel(config.region)],
          [t("about.auth"), config.auth_enabled ? t("about.enabled") : t("about.disabled")],
          [t("about.syncInterval"), config.sync_interval || "—"],
          [t("about.proxy"), config.proxy ? t("about.enabled") : t("about.disabled")]
        ])]),
        card("about.enrichment", "", [
          el("ul", { class: "list-plain" }, providerRows.map(function (row) {
            return el("li", { class: "list-row" },
              el("span", { class: "name", text: row[0] }),
              pill(row[1] ? t("about.enabled") : t("about.disabled"), row[1] ? "ok" : "neutral")
            );
          }))
        ]),
        card("about.safety", "", [
          el("p", { class: "about-note", text: t("about.safetyBody") }),
          el("div", { class: "link-row" },
            el("a", { class: "btn btn-sm", href: build.repo || "https://github.com/ctkqiang/warden", target: "_blank", rel: "noreferrer noopener" }, t("about.repoLink"))
          )
        ])
      )
    );
  }

  function kvRowsPlain(rows) {
    return el("dl", { class: "kv" }, rows.map(function (row) {
      return [el("dt", { text: row[0] }), el("dd", { text: String(row[1]) })];
    }));
  }

  /* ------------------------------------------------------------ router */
  const RENDERERS = {
    dashboard: renderDashboard,
    lookup: renderLookup,
    clusters: renderClusters,
    feeds: renderFeeds,
    about: renderAbout
  };

  function hashQuery(name) {
    const hash = window.location.hash;
    const index = hash.indexOf("?");
    if (index < 0) return "";
    const params = new URLSearchParams(hash.slice(index + 1));
    return params.get(name) || "";
  }

  function currentView() {
    const hash = window.location.hash.replace(/^#\/?/, "").split("?")[0];
    return VIEWS.indexOf(hash) >= 0 ? hash : "dashboard";
  }

  function render() {
    const view = currentView();
    state.view = view;
    state.lastUpdated = null;

    if (state.controller) state.controller.abort();
    if (state.refreshTimer) { window.clearInterval(state.refreshTimer); state.refreshTimer = null; }
    if (state.syncTimer) { window.clearInterval(state.syncTimer); state.syncTimer = null; }

    state.controller = new AbortController();

    document.querySelectorAll(".nav-link").forEach(function (link) {
      link.classList.toggle("is-active", link.dataset.view === view);
    });

    document.getElementById("view-title").textContent = t(VIEW_KEYS[view]);
    document.title = "Warden — " + t(VIEW_KEYS[view]);

    const content = document.getElementById("content");
    clear(content);
    content.append(skeleton(4));

    document.getElementById("sidebar").classList.remove("is-open");

    const run = RENDERERS[view];

    run(content, state.controller.signal).then(function () {
      state.lastUpdated = new Date();

      if (view === "dashboard") {
        state.refreshTimer = window.setInterval(function () {
          if (document.visibilityState === "visible") render();
        }, 30000);
      }
    }).catch(function (error) {
      if (error && error.name === "AbortError") return;
      clear(content);
      content.append(errorState(error, function () { render(); }));
      if (error.status === 401) toast(t("toast.token"), "warn");
    });
  }

  /* ------------------------------------------------------------ health */
  async function refreshHealth() {
    const dot = document.getElementById("health-dot");
    const label = document.getElementById("health-text");

    try {
      const health = await api("/api/health");
      dot.className = "status-dot ok";
      label.textContent = (health.version || "ok") + " · " + num(health.database ? health.database.ioc_count : 0);

      const versionNode = document.getElementById("app-version");
      if (versionNode) versionNode.textContent = health.version || "dev";
    } catch (error) {
      dot.className = "status-dot error";
      label.textContent = t("app.offline");
    }
  }

  async function refreshRegion() {
    try {
      const config = state.config || await api("/api/config");
      state.config = config;

      document.getElementById("region-label").textContent = config.region === "cn" ? t("app.regionCN") : t("app.regionGlobal");
      document.getElementById("region-dot").className = "status-dot " + (config.region === "cn" ? "warn" : "info");
    } catch (error) {
      /* 区域徽标不是关键路径，失败时保持默认值。 */
    }
  }

  /* ------------------------------------------------------------ i18n DOM */
  function applyStaticTranslations() {
    document.documentElement.lang = state.lang;

    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      node.textContent = t(node.dataset.i18n);
    });

    document.querySelectorAll("[data-i18n-title]").forEach(function (node) {
      node.setAttribute("title", t(node.dataset.i18nTitle));
    });

    document.querySelectorAll("[data-i18n-aria-label]").forEach(function (node) {
      node.setAttribute("aria-label", t(node.dataset.i18nAriaLabel));
    });

    document.querySelectorAll(".lang-btn").forEach(function (button) {
      const target = button.dataset.lang;
      const active = target === state.langMode;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function setLanguage(choice) {
    let nextMode = state.langMode;
    let nextLang = state.lang;

    if (String(choice || "").trim().toLowerCase() === "auto") {
      nextMode = "auto";
      nextLang = detectSystemLanguage();
    } else {
      const parsed = normalizeLanguage(choice);
      if (!parsed || !I18N[parsed]) return;
      nextMode = parsed;
      nextLang = parsed;
    }

    const changed = nextMode !== state.langMode || nextLang !== state.lang;
    if (!changed) return;

    const langChanged = nextLang !== state.lang;
    state.langMode = nextMode;
    state.lang = nextLang;
    localStorage.setItem("warden.lang", nextMode);

    if (langChanged) {
      state.lookup.lastResult = null;
    }

    applyStaticTranslations();
    render();
    refreshRegion();
    refreshHealth();
  }

  /* ------------------------------------------------------------ events */
  function bindEvents() {
    document.querySelectorAll(".lang-btn").forEach(function (button) {
      button.addEventListener("click", function () { setLanguage(button.dataset.lang); });
    });

    window.addEventListener("hashchange", function () {
      document.getElementById("sidebar").classList.remove("is-open");
      document.getElementById("menu-btn").setAttribute("aria-expanded", "false");
      render();
    });

    document.getElementById("menu-btn").addEventListener("click", function (event) {
      const sidebar = document.getElementById("sidebar");
      const open = sidebar.classList.toggle("is-open");
      event.currentTarget.setAttribute("aria-expanded", open ? "true" : "false");
    });

    document.getElementById("drawer-close").addEventListener("click", function () {
      document.getElementById("drawer").hidden = true;
    });

    document.getElementById("drawer").addEventListener("click", function (event) {
      if (event.target.id === "drawer") event.currentTarget.hidden = true;
    });

    document.getElementById("shortcuts-close").addEventListener("click", function () {
      document.getElementById("shortcuts").close();
    });

    document.addEventListener("keydown", function (event) {
      const target = event.target;
      const typing = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable);

      if (event.key === "Escape") {
        document.getElementById("drawer").hidden = true;
        const dialog = document.getElementById("shortcuts");
        if (dialog.open) dialog.close();
        return;
      }

      if (typing) return;

      if (event.key === "/") {
        event.preventDefault();
        if (state.view !== "lookup") { window.location.hash = "#/lookup"; return; }
        const input = document.getElementById("lookup-input");
        if (input) input.focus();
        return;
      }

      if (event.key === "?") {
        event.preventDefault();
        const dialog = document.getElementById("shortcuts");
        if (!dialog.open) dialog.showModal();
        return;
      }

      if (event.key === "r") {
        event.preventDefault();
        render();
        refreshHealth();
        return;
      }

      const index = Number(event.key);
      if (index >= 1 && index <= VIEWS.length) {
        window.location.hash = "#/" + VIEWS[index - 1];
      }
    });

    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible") refreshHealth();
    });

    window.addEventListener("languagechange", function () {
      if (state.langMode !== "auto") return;
      const detected = detectSystemLanguage();
      if (detected === state.lang) return;
      state.lang = detected;
      state.lookup.lastResult = null;
      applyStaticTranslations();
      render();
      refreshRegion();
      refreshHealth();
    });
  }

  /* ------------------------------------------------------------ boot */
  function boot() {
    applyStaticTranslations();
    bindEvents();
    render();
    refreshRegion();
    refreshHealth();

    state.healthTimer = window.setInterval(refreshHealth, 30000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
