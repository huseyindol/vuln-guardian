#!/usr/bin/env bun
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import nodemailer from "nodemailer";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");
const STATE_PATH = path.join(REPO_ROOT, "src/data/guardian-state.json");
const DASHBOARD_URL = "https://skillstudio-zeta.vercel.app";

const args = new Set(process.argv.slice(2));
const DRY_RUN =
  args.has("--dry-run") ||
  String(process.env.DRY_RUN || "").toLowerCase() === "true";
const NO_EMAIL = args.has("--no-email");

const GUARDIAN_GITHUB_TOKEN = (
  process.env.GUARDIAN_GITHUB_TOKEN ||
  process.env.GITHUB_TOKEN ||
  ""
).trim();

const GMAIL_USER = (process.env.GMAIL_USER || "huseyindol@gmail.com").trim();
const GMAIL_APP_PASSWORD = (process.env.GMAIL_APP_PASSWORD || "").replace(
  /\s+/g,
  ""
);
const ALERT_EMAIL_TO = (process.env.ALERT_EMAIL_TO || GMAIL_USER).trim();

const NPM_LOCKSTEP_FAMILIES = [
  [
    "vitest",
    "@vitest/ui",
    "@vitest/coverage-v8",
    "@vitest/coverage-istanbul",
    "@vitest/browser",
    "@vitest/runner",
    "@vitest/spy",
    "@vitest/utils",
    "@vitest/mocker",
    "@vitest/pretty-format",
    "@vitest/expect",
    "@vitest/snapshot",
  ],
  ["react", "react-dom"],
];

const LIVE_HEALTH_ENDPOINTS = {
  "elly-tenant": { url: "https://huseyindol.com", expectText: null },
  "elly-admin": { url: "https://admin.huseyindol.com", expectText: null },
  "elly-backend": {
    url: "https://api.huseyindol.com/actuator/health",
    expectText: '"UP"',
  },
  tarifekiyasla: { url: "https://tarifekiyasla.com", expectText: null },
  arabapusula: { url: "https://arabapusula.com", expectText: null },
};

function log(msg) {
  console.log(`[nightly-guardian] ${msg}`);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatIstanbulDateTime(iso) {
  try {
    return new Intl.DateTimeFormat("tr-TR", {
      timeZone: "Europe/Istanbul",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

function toIstanbulDateKey(iso) {
  try {
    const d = new Date(iso);
    const local = new Date(d.getTime() + 3 * 60 * 60 * 1000);
    return local.toISOString().slice(0, 10);
  } catch {
    return new Date().toISOString().slice(0, 10);
  }
}

function computeNextDailyScanIso(dailyTime = "20:30") {
  const [hh, mm] = String(dailyTime)
    .split(":")
    .map((n) => Number(n));
  const now = new Date();
  const tzOffsetMs = 3 * 60 * 60 * 1000;
  const localNow = new Date(now.getTime() + tzOffsetMs);
  const targetLocal = new Date(localNow);
  targetLocal.setUTCHours(
    Number.isFinite(hh) ? hh : 20,
    Number.isFinite(mm) ? mm : 30,
    0,
    0
  );
  if (targetLocal.getTime() <= localNow.getTime()) {
    targetLocal.setUTCDate(targetLocal.getUTCDate() + 1);
  }
  return new Date(targetLocal.getTime() - tzOffsetMs).toISOString();
}

function cleanVersionString(raw) {
  if (!raw || typeof raw !== "string") return "";
  const trimmed = raw.trim().replace(/^[\^~>=<v\s]+/, "");
  const match = trimmed.match(/^([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)/);
  return match ? match[1] : trimmed.split(/\s+/)[0];
}

function isPrereleaseVersion(v) {
  return /(?:^|[-.])(alpha|beta|rc|m\d+|snapshot|dev|preview)/i.test(String(v || "")) ||
    (String(v || "").includes("-") && !/\+hotfix/i.test(String(v || "")));
}

function parseSemverParts(v) {
  const cleaned = cleanVersionString(v);
  const core = cleaned
    .replace(/\.(Final|RELEASE|GA|jre\d+)$/i, "")
    .split(/[+-]/)[0];
  const parts = core.split(".");
  return {
    major: Number(parts[0]) || 0,
    minor: Number(parts[1]) || 0,
    patch: Number(parts[2]) || 0,
    extra: Number(parts[3]) || 0,
    isPrerelease: isPrereleaseVersion(cleaned),
  };
}

function compareSemver(a, b) {
  const ca = cleanVersionString(a).replace(/\.(Final|RELEASE|GA|jre\d+)$/i, "");
  const cb = cleanVersionString(b).replace(/\.(Final|RELEASE|GA|jre\d+)$/i, "");
  const [coreA, preA] = ca.split("-");
  const [coreB, preB] = cb.split("-");
  const pa = coreA.split(".").map((x) => Number(x) || 0);
  const pb = coreB.split(".").map((x) => Number(x) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  if (!preA && preB) return 1;
  if (preA && !preB) return -1;
  if (preA && preB) return preA.localeCompare(preB);
  return 0;
}

function satisfiesSingleClause(version, clause) {
  const c = clause.trim();
  if (!c || c === "*") return true;
  const m = c.match(
    /^(>=|<=|>|<|=)?\s*([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$/
  );
  if (!m) return false;
  const op = m[1] || "=";
  const target = m[2];
  const cmp = compareSemver(version, target);
  if (op === ">=") return cmp >= 0;
  if (op === "<=") return cmp <= 0;
  if (op === ">") return cmp > 0;
  if (op === "<") return cmp < 0;
  return cmp === 0;
}

function satisfiesSemverRange(version, rangeExpr) {
  if (!rangeExpr || typeof rangeExpr !== "string") return false;
  const branches = rangeExpr
    .split("||")
    .map((b) => b.trim())
    .filter(Boolean);
  for (const branch of branches) {
    const clauses = branch.split(/\s+/).filter(Boolean);
    if (
      clauses.length > 0 &&
      clauses.every((cl) => satisfiesSingleClause(version, cl))
    ) {
      return true;
    }
  }
  return false;
}

function classifyUpgradeRisk(installedVersion, fixedVersion) {
  if (!fixedVersion) {
    return {
      risk: "MANUAL_ONLY",
      reason:
        "Paketin yeni/yamalı bir sürümü henüz yayınlanmadı (geliştirici bildirimi hata olarak değerlendirmiyor veya bilerek güncellemiyor olabilir). Sistem davranışını etkilememek için başka bir pakete otomatik geçiş yapılmaz.",
    };
  }
  const cur = parseSemverParts(installedVersion);
  const target = parseSemverParts(fixedVersion);
  if (target.major > cur.major) {
    return {
      risk: "BREAKING_MAJOR",
      reason: `MAJOR SÜRÜM GEÇİŞİ (v${cur.major} -> v${target.major}): Tam build & test kapısından geçirilerek uygulanır.`,
    };
  }
  if (target.major === cur.major && target.minor > cur.minor) {
    return {
      risk: "MINOR_VERIFY",
      reason: `Minor Sürüm Güncellemesi (${installedVersion} -> ${fixedVersion}).`,
    };
  }
  return {
    risk: "SAFE_PATCH",
    reason: `Güvenli Patch Güncellemesi (${installedVersion} -> ${fixedVersion}).`,
  };
}

function extractGithubRepoSlug(repoUrl) {
  if (!repoUrl) return null;
  const cleaned = repoUrl
    .trim()
    .replace(/^https?:\/\/github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/\/$/, "");
  return /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned) ? cleaned : null;
}

function runCmd(cmd, argsList, cwd, envExtra = {}) {
  return spawnSync(cmd, argsList, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...envExtra },
    maxBuffer: 35 * 1024 * 1024,
  });
}

function runShell(command, cwd, envOverrides = {}) {
  return spawnSync("bash", ["-lc", command], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, CI: "true", ...envOverrides },
    maxBuffer: 35 * 1024 * 1024,
  });
}

function parseManifestPackages(ecosystem, content) {
  const packages = [];
  if (ecosystem === "npm") {
    const json = JSON.parse(content);
    for (const sec of ["dependencies", "devDependencies", "overrides"]) {
      const obj = json[sec];
      if (!obj || typeof obj !== "object") continue;
      for (const [name, spec] of Object.entries(obj)) {
        if (typeof spec !== "string") continue;
        const cleanVersion = cleanVersionString(spec);
        if (
          !cleanVersion ||
          cleanVersion.startsWith("workspace:") ||
          cleanVersion.startsWith("file:")
        ) {
          continue;
        }
        packages.push({
          name,
          rawSpec: spec,
          cleanVersion,
          section: sec,
          ecosystem: "npm",
          status: "SAFE",
          vulnerabilityCount: 0,
          recommendedSafeVersion: null,
        });
      }
    }
  } else if (ecosystem === "Pub") {
    const lines = content.split(/\r?\n/);
    let currentSection = null;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (
        /^dependencies:\s*$/.test(trimmed) ||
        /^dev_dependencies:\s*$/.test(trimmed)
      ) {
        currentSection = "pubspec";
        continue;
      }
      if (/^[a-zA-Z0-9_]+:\s*$/.test(line)) {
        currentSection = null;
        continue;
      }
      if (currentSection && /^\s{2}[a-zA-Z0-9_]+\s*:\s*(.+)$/.test(line)) {
        const m = line.match(/^\s{2}([a-zA-Z0-9_]+)\s*:\s*(.+)$/);
        if (m) {
          const pkgName = m[1].trim();
          const rawVal = m[2].replace(/#.*$/, "").trim();
          if (!rawVal || rawVal === "flutter" || rawVal.startsWith("{")) continue;
          const cleanVer = cleanVersionString(rawVal.replace(/['"]/g, ""));
          if (!cleanVer || !/^[0-9]/.test(cleanVer)) continue;
          packages.push({
            name: pkgName,
            rawSpec: rawVal,
            cleanVersion: cleanVer,
            section: "pubspec",
            ecosystem: "Pub",
            status: "SAFE",
            vulnerabilityCount: 0,
            recommendedSafeVersion: null,
          });
        }
      }
    }
  }
  return packages;
}

// bun.lock yoksa ve package-lock.json varsa proje npm ile yönetiliyordur.
function usesNpmLock(repoDir) {
  return (
    !fs.existsSync(path.join(repoDir, "bun.lock")) &&
    fs.existsSync(path.join(repoDir, "package-lock.json"))
  );
}

function npmLockfileName(repoDir) {
  return usesNpmLock(repoDir) ? "package-lock.json" : "bun.lock";
}

// Lock dosyasını bun.lock biçiminde döndürür; package-lock.json aynı biçime çevrilir.
function readLockAsBunFormat(repoDir) {
  const lockPath = path.join(repoDir, npmLockfileName(repoDir));
  if (!fs.existsSync(lockPath)) return null;
  const raw = fs.readFileSync(lockPath, "utf8");
  if (!usesNpmLock(repoDir)) return raw;
  const packages = {};
  for (const [key, val] of Object.entries(JSON.parse(raw).packages || {})) {
    if (!key.includes("node_modules/") || !val.version || val.link) continue;
    const resKey = key.replace(/(^|\/)node_modules\//g, "$1");
    const name = val.name || key.split("node_modules/").pop();
    packages[resKey] = [
      `${name}@${val.version}`,
      "",
      {
        dependencies: val.dependencies,
        optionalDependencies: val.optionalDependencies,
        peerDependencies: val.peerDependencies,
      },
    ];
  }
  return JSON.stringify({ packages });
}

function parseBunLockPackages(content) {
  const packages = [];
  if (!content) return packages;
  const cleanJsonText = content.replace(/,\s*([}\]])/g, "$1");
  let parsed;
  try {
    parsed = JSON.parse(cleanJsonText);
  } catch {
    return packages;
  }
  const entries = parsed.packages || {};
  const seen = new Set();
  for (const [resKey, val] of Object.entries(entries)) {
    if (!Array.isArray(val) || typeof val[0] !== "string") continue;
    const specStr = val[0].trim();
    const atIdx = specStr.lastIndexOf("@");
    if (atIdx <= 0) continue;
    const pkgName = specStr.slice(0, atIdx);
    const rawVer = specStr.slice(atIdx + 1);
    if (
      !pkgName ||
      !rawVer ||
      rawVer.startsWith("workspace:") ||
      rawVer.startsWith("file:") ||
      rawVer.startsWith("link:")
    ) {
      continue;
    }
    const cleanVersion = cleanVersionString(rawVer);
    if (!cleanVersion || !/^[0-9]/.test(cleanVersion)) continue;
    const dedupeKey = `${pkgName}@${cleanVersion}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    packages.push({
      name: pkgName,
      rawSpec: rawVer,
      cleanVersion,
      section: "lockfile",
      dependencyPath: resKey !== pkgName ? resKey : undefined,
      ecosystem: "npm",
      status: "SAFE",
      vulnerabilityCount: 0,
      recommendedSafeVersion: null,
    });
  }
  return packages;
}

function parsePubspecLockPackages(content) {
  const packages = [];
  if (!content) return packages;
  const lines = content.split(/\r?\n/);
  let inPackages = false;
  let currentPkg = null;
  const seen = new Set();
  for (const line of lines) {
    if (/^packages:\s*$/.test(line.trim())) {
      inPackages = true;
      continue;
    }
    if (!inPackages) continue;
    if (/^[a-zA-Z0-9_]+:\s*$/.test(line) && !line.startsWith(" ")) break;
    const pkgMatch = line.match(/^  ([a-zA-Z0-9_-]+):\s*$/);
    if (pkgMatch) {
      currentPkg = pkgMatch[1];
      continue;
    }
    const verMatch = line.match(/^\s{4}version:\s*"([^"]+)"/);
    if (currentPkg && verMatch) {
      const rawVer = verMatch[1].trim();
      const cleanVersion = cleanVersionString(rawVer);
      if (cleanVersion && /^[0-9]/.test(cleanVersion)) {
        const key = `${currentPkg}@${cleanVersion}`;
        if (!seen.has(key)) {
          seen.add(key);
          packages.push({
            name: currentPkg,
            rawSpec: rawVer,
            cleanVersion,
            section: "lockfile",
            ecosystem: "Pub",
            status: "SAFE",
            vulnerabilityCount: 0,
            recommendedSafeVersion: null,
          });
        }
      }
      currentPkg = null;
    }
  }
  return packages;
}

/**
 * Lockfile-first merge: when a lockfile exists, update manifest entries' `cleanVersion`
 * to the real resolved lockfile version (never scanning `package.json` `^` lower bounds!)
 * and append remaining lockfile entries (including nested duplicate versions).
 */
function mergeManifestAndLockfile(manifestPkgs, lockfilePkgs) {
  if (!lockfilePkgs || lockfilePkgs.length === 0) {
    return [...manifestPkgs];
  }
  const lockByName = new Map();
  for (const lp of lockfilePkgs) {
    const arr = lockByName.get(lp.name) || [];
    arr.push(lp);
    lockByName.set(lp.name, arr);
  }

  const merged = manifestPkgs.map((mp) => {
    const matches = lockByName.get(mp.name);
    if (!matches || matches.length === 0) return { ...mp };
    const rootMatch =
      matches.find((m) => !m.dependencyPath) ||
      [...matches].sort((a, b) => compareSemver(b.cleanVersion, a.cleanVersion))[0];
    return {
      ...mp,
      cleanVersion: rootMatch.cleanVersion,
    };
  });

  const seen = new Set(merged.map((p) => `${p.name}@${p.cleanVersion}`));
  for (const lp of lockfilePkgs) {
    const key = `${lp.name}@${lp.cleanVersion}`;
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(lp);
    }
  }
  return merged;
}

function runMavenWithFallback(argsList, repoDir) {
  const mvnwPath = path.join(repoDir, "mvnw");
  if (fs.existsSync(mvnwPath)) {
    try {
      fs.chmodSync(mvnwPath, 0o755);
    } catch {
      // ignore chmod issues
    }
    const res = runCmd("./mvnw", argsList, repoDir);
    if (res.status === 0) return res;
    log(
      `[UYARI] ./mvnw başarısız (status=${res.status}), sistem 'mvn' deneniyor...`
    );
  }
  return runCmd("mvn", argsList, repoDir);
}

function resolveMavenDependencyTree(repoDir, pomRaw) {
  const outFile = path.join(repoDir, ".vg-maven-deps.txt");
  const res = runMavenWithFallback(
    ["-B", "-q", "dependency:list", `-DoutputFile=${outFile}`, "-DappendOutput=false"],
    repoDir
  );

  const directCoords = new Set();
  const depRegex = /<dependency>([\s\S]*?)<\/dependency>/g;
  let m;
  while ((m = depRegex.exec(pomRaw)) !== null) {
    const g = m[1].match(/<groupId>([\s\S]*?)<\/groupId>/)?.[1]?.trim();
    const a = m[1].match(/<artifactId>([\s\S]*?)<\/artifactId>/)?.[1]?.trim();
    if (g && a) directCoords.add(`${g}:${a}`);
  }

  const packages = [];
  const seen = new Set();

  if (fs.existsSync(outFile)) {
    const lines = fs.readFileSync(outFile, "utf8").split(/\r?\n/);
    fs.rmSync(outFile, { force: true });
    for (const line of lines) {
      const lm = line
        .trim()
        .match(
          /^([^:\s]+):([^:\s]+):[^:\s]+:(?:[^:\s]+:)?([^:\s]+):(compile|runtime|test|provided)/
        );
      if (!lm) continue;
      const coord = `${lm[1]}:${lm[2]}`;
      const ver = lm[3].trim();
      const key = `${coord}@${ver}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const isDirect = directCoords.has(coord);
      packages.push({
        name: coord,
        rawSpec: ver,
        cleanVersion: ver,
        section: isDirect ? "maven" : "lockfile",
        dependencyPath: isDirect ? undefined : `maven:${lm[4]}`,
        ecosystem: "Maven",
        status: "SAFE",
        vulnerabilityCount: 0,
        recommendedSafeVersion: null,
      });
    }
  } else {
    log(
      `[UYARI] Maven dependency:list çalıştırılamadı (status=${res.status}): ${(res.stderr || res.stdout || "").slice(-300)}`
    );
  }

  return packages;
}

function resolveMavenDependencyParents(repoDir) {
  const parentsByCoord = new Map();
  const outFile = path.join(repoDir, ".vg-maven-tree.txt");
  const res = runMavenWithFallback(
    ["-B", "-q", "dependency:tree", `-DoutputFile=${outFile}`, "-DoutputType=text"],
    repoDir
  );
  if (!fs.existsSync(outFile)) {
    log(
      `[UYARI] Maven dependency:tree alınamadı (status=${res.status})`
    );
    return parentsByCoord;
  }

  const lines = fs.readFileSync(outFile, "utf8").split(/\r?\n/);
  fs.rmSync(outFile, { force: true });

  let currentTopDirect = null;
  for (const rawLine of lines) {
    if (!rawLine.trim()) continue;
    const coordMatch = rawLine.match(/([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):[^:\s]+:/);
    if (!coordMatch) continue;
    const coord = `${coordMatch[1]}:${coordMatch[2]}`;

    // Root project line has no tree connectors
    if (!/[+|\\]-/.test(rawLine)) continue;

    // Depth 1: e.g. "+- group:artifact:jar:version:scope" or "\- group:..."
    if (/^[+\\]- /.test(rawLine)) {
      currentTopDirect = coord;
      continue;
    }

    if (currentTopDirect && coord !== currentTopDirect) {
      const set = parentsByCoord.get(coord) || new Set();
      set.add(currentTopDirect);
      parentsByCoord.set(coord, set);
    }
  }

  return parentsByCoord;
}

function compactPackagesForState(packages) {
  return packages.filter((p) => p.section !== "lockfile" || p.status !== "SAFE");
}

function normalizeSeverity(raw) {
  const s = String(raw || "MEDIUM").toUpperCase();
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH") return "HIGH";
  if (s === "MODERATE" || s === "MEDIUM") return "MEDIUM";
  return "LOW";
}

function deriveOsvSeverity(detail) {
  const dbSev = detail?.database_specific?.severity?.toUpperCase();
  if (dbSev === "CRITICAL") return { severity: "CRITICAL", score: 9.4 };
  if (dbSev === "HIGH") return { severity: "HIGH", score: 8.1 };
  if (dbSev === "MODERATE" || dbSev === "MEDIUM")
    return { severity: "MEDIUM", score: 5.8 };
  if (dbSev === "LOW") return { severity: "LOW", score: 3.3 };
  for (const s of detail?.severity || []) {
    const sc = String(s.score || "");
    if (/^[0-9]+(\.[0-9]+)?$/.test(sc)) {
      const n = parseFloat(sc);
      if (n >= 9.0) return { severity: "CRITICAL", score: n };
      if (n >= 7.0) return { severity: "HIGH", score: n };
      if (n >= 4.0) return { severity: "MEDIUM", score: n };
      return { severity: "LOW", score: n };
    }
    if (sc.includes("/C:H/I:H/A:H")) return { severity: "CRITICAL", score: 9.8 };
    if (sc.includes("/C:H") || sc.includes("/I:H") || sc.includes("/A:H")) {
      return { severity: "HIGH", score: 7.8 };
    }
  }
  return { severity: "MEDIUM", score: 6.0 };
}

function extractOsvFixedCandidates(detail, pkgName) {
  const fixedList = [];
  for (const aff of detail?.affected || []) {
    if (
      aff?.package?.name &&
      aff.package.name.toLowerCase() !== pkgName.toLowerCase()
    ) {
      continue;
    }
    for (const r of aff?.ranges || []) {
      for (const ev of r?.events || []) {
        if (ev.fixed) fixedList.push(ev.fixed);
      }
    }
  }
  return fixedList.sort(compareSemver);
}

const osvCleanCache = new Map();
async function filterOsvCleanVersions(ecosystem, pkgName, candidates) {
  const unique = Array.from(new Set(candidates)).filter(Boolean);
  if (unique.length === 0) return [];

  const toQuery = [];
  for (const ver of unique) {
    const key = `${ecosystem}:${pkgName}:${ver}`;
    if (!osvCleanCache.has(key)) toQuery.push(ver);
  }

  for (let i = 0; i < toQuery.length; i += 80) {
    const slice = toQuery.slice(i, i + 80);
    try {
      const resp = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          queries: slice.map((ver) => ({
            package: { name: pkgName, ecosystem },
            version: ver,
          })),
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        slice.forEach((ver, idx) => {
          const isClean = ((data.results || [])[idx]?.vulns || []).length === 0;
          osvCleanCache.set(`${ecosystem}:${pkgName}:${ver}`, isClean);
        });
      }
    } catch {
      // Leave uncached on network error
    }
  }

  return unique.filter((ver) => osvCleanCache.get(`${ecosystem}:${pkgName}:${ver}`) === true);
}

async function queryOsvBatch(packages) {
  if (!packages || packages.length === 0) return new Map();
  const queries = packages.map((p) => ({
    package: { name: p.name, ecosystem: p.ecosystem },
    version: p.cleanVersion,
  }));
  const batchResults = [];
  for (let i = 0; i < queries.length; i += 80) {
    const slice = queries.slice(i, i + 80);
    const resp = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: slice }),
    });
    if (!resp.ok) {
      throw new Error(`OSV querybatch HTTP ${resp.status}`);
    }
    const data = await resp.json();
    batchResults.push(...(data.results || []));
  }

  const vulnIdSet = new Set();
  for (const res of batchResults) {
    for (const v of res?.vulns || []) {
      if (v?.id) vulnIdSet.add(v.id);
    }
  }

  const detailsMap = new Map();
  await Promise.all(
    Array.from(vulnIdSet).map(async (id) => {
      try {
        const r = await fetch(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`
        );
        if (r.ok) detailsMap.set(id, await r.json());
      } catch {
        // Ignore transient single fetch error
      }
    })
  );

  const perPkgIndex = new Map();
  for (let i = 0; i < packages.length; i++) {
    const rawVulns = batchResults[i]?.vulns || [];
    if (rawVulns.length === 0) continue;
    perPkgIndex.set(
      i,
      rawVulns.map((v) => detailsMap.get(v.id) || v)
    );
  }
  return perPkgIndex;
}

function runBunAudit(repoDir) {
  const jsonRes = runCmd("bun", ["audit", "--json"], repoDir);
  const rawJson = `${jsonRes.stdout || ""}\n${jsonRes.stderr || ""}`;
  let auditMap = {};
  const jsonStart = rawJson.indexOf("{");
  const jsonEnd = rawJson.lastIndexOf("}");
  if (jsonStart !== -1 && jsonEnd > jsonStart) {
    try {
      auditMap = JSON.parse(rawJson.slice(jsonStart, jsonEnd + 1));
    } catch {
      auditMap = {};
    }
  }

  // Also parse plain `bun audit` for parent dependency chains (e.g. `lighthouse › puppeteer-core › ...`)
  const textRes = runCmd("bun", ["audit"], repoDir);
  const rawText = `${textRes.stdout || ""}\n${textRes.stderr || ""}`;
  const chainsByPkg = new Map();
  let currentPkg = null;
  for (const line of rawText.split(/\r?\n/)) {
    const headerMatch = line.match(/^([@a-zA-Z0-9_./-]+)\s+[<>~=0-9.*| -]+$/);
    if (headerMatch && !line.startsWith(" ") && !line.startsWith("bun audit")) {
      currentPkg = headerMatch[1].trim();
      continue;
    }
    if (currentPkg && line.startsWith("  ") && line.includes("›")) {
      const chain = line
        .trim()
        .split("›")
        .map((s) => s.trim())
        .filter(Boolean);
      if (chain.length > 0) {
        const arr = chainsByPkg.get(currentPkg) || [];
        arr.push(chain);
        chainsByPkg.set(currentPkg, arr);
      }
    }
  }

  return { auditMap, chainsByPkg };
}

const npmMetaCache = new Map();
async function fetchNpmPackageMeta(pkgName) {
  if (npmMetaCache.has(pkgName)) return npmMetaCache.get(pkgName);
  try {
    const resp = await fetch(
      `https://registry.npmjs.org/${encodeURIComponent(pkgName)}`,
      { headers: { Accept: "application/vnd.npm.install-v1+json" } }
    );
    if (!resp.ok) {
      const empty = { versions: [], latest: null };
      npmMetaCache.set(pkgName, empty);
      return empty;
    }
    const data = await resp.json();
    const versions = Object.keys(data.versions || {}).sort(compareSemver);
    const latest = data["dist-tags"]?.latest || versions[versions.length - 1] || null;
    const result = { versions, latest };
    npmMetaCache.set(pkgName, result);
    return result;
  } catch {
    const empty = { versions: [], latest: null };
    npmMetaCache.set(pkgName, empty);
    return empty;
  }
}

const mavenMetaCache = new Map();
async function fetchMavenPublishedVersions(coord) {
  if (mavenMetaCache.has(coord)) return mavenMetaCache.get(coord);
  const [groupId, artifactId] = coord.split(":");
  if (!groupId || !artifactId) return [];
  const url = `https://repo1.maven.org/maven2/${groupId.replace(/\./g, "/")}/${artifactId}/maven-metadata.xml`;
  try {
    const resp = await fetch(url);
    if (!resp.ok) {
      mavenMetaCache.set(coord, []);
      return [];
    }
    const xml = await resp.text();
    const versions = [];
    const re = /<version>([^<]+)<\/version>/g;
    let m;
    while ((m = re.exec(xml)) !== null) {
      versions.push(m[1].trim());
    }
    mavenMetaCache.set(coord, versions);
    return versions;
  } catch {
    mavenMetaCache.set(coord, []);
    return [];
  }
}

async function resolvePublishedSafeNpmVersion(
  pkgName,
  installedVersion,
  vulnerableRangeStrings,
  osvFixedCandidates
) {
  const { versions, latest } = await fetchNpmPackageMeta(pkgName);
  const allowPre = isPrereleaseVersion(installedVersion);
  const newer = versions.filter(
    (v) =>
      (allowPre || !isPrereleaseVersion(v)) &&
      compareSemver(v, installedVersion) > 0
  );
  if (newer.length === 0) return null;

  const filtered = newer.filter((v) => {
    for (const vr of vulnerableRangeStrings) {
      if (vr && satisfiesSemverRange(v, vr)) return false;
    }
    if (osvFixedCandidates.length > 0) {
      const sameMajFixes = osvFixedCandidates.filter(
        (f) => parseSemverParts(f).major === parseSemverParts(v).major
      );
      if (sameMajFixes.length > 0) {
        if (compareSemver(v, sameMajFixes[sameMajFixes.length - 1]) < 0) return false;
      } else if (compareSemver(v, osvFixedCandidates[0]) < 0) {
        return false;
      }
    }
    return true;
  });

  if (filtered.length === 0) return null;

  // Test a curated sample (lowest few same-major, lowest few higher-major, plus latest) against live OSV.dev!
  const curMaj = parseSemverParts(installedVersion).major;
  const sameMaj = filtered.filter((v) => parseSemverParts(v).major === curMaj);
  const nextMaj = filtered.filter((v) => parseSemverParts(v).major > curMaj);

  const sample = [];
  if (sameMaj.length > 0) {
    sample.push(...sameMaj.slice(0, 6), sameMaj[sameMaj.length - 1]);
  }
  if (nextMaj.length > 0) {
    sample.push(...nextMaj.slice(0, 6), nextMaj[nextMaj.length - 1]);
  }
  if (latest && filtered.includes(latest)) sample.push(latest);

  const cleanOnes = await filterOsvCleanVersions("npm", pkgName, sample);
  if (cleanOnes.length === 0) return null;

  cleanOnes.sort(compareSemver);
  const cleanSameMaj = cleanOnes.find((v) => parseSemverParts(v).major === curMaj);
  return cleanSameMaj || cleanOnes[0];
}

async function resolvePublishedSafeMavenVersion(
  coord,
  installedVersion,
  osvFixedCandidates
) {
  const published = await fetchMavenPublishedVersions(coord);
  const publishedSet = new Set(published);
  const allowPre = isPrereleaseVersion(installedVersion);
  const newer = published
    .filter(
      (v) =>
        (allowPre || !isPrereleaseVersion(v)) &&
        compareSemver(v, installedVersion) > 0
    )
    .sort(compareSemver);

  if (newer.length === 0 && osvFixedCandidates.length === 0) return null;

  const curMaj = parseSemverParts(installedVersion).major;
  const candidatePool = new Set();

  for (const fx of osvFixedCandidates) {
    if (
      (published.length === 0 || publishedSet.has(fx)) &&
      compareSemver(fx, installedVersion) > 0
    ) {
      candidatePool.add(fx);
    }
  }
  const sameMajNewer = newer.filter((v) => parseSemverParts(v).major === curMaj);
  const highMajNewer = newer.filter((v) => parseSemverParts(v).major > curMaj);
  if (sameMajNewer.length > 0) {
    sameMajNewer.slice(-10).forEach((v) => candidatePool.add(v));
  }
  if (highMajNewer.length > 0) {
    highMajNewer.slice(0, 6).forEach((v) => candidatePool.add(v));
    highMajNewer.slice(-2).forEach((v) => candidatePool.add(v));
  }

  const ordered = Array.from(candidatePool).sort(compareSemver);
  const cleanOnes = await filterOsvCleanVersions("Maven", coord, ordered);
  if (cleanOnes.length === 0) return null;

  cleanOnes.sort(compareSemver);
  const cleanSameMaj = cleanOnes.filter((v) => parseSemverParts(v).major === curMaj);
  return cleanSameMaj.length > 0 ? cleanSameMaj[0] : cleanOnes[0];
}

async function scanClonedProject(project, repoDir) {
  const manifestPath = path.join(repoDir, project.manifestFile);
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Manifest bulunamadı: ${project.manifestFile} (${project.name})`);
  }
  const manifestRaw = fs.readFileSync(manifestPath, "utf8");

  let allPackages = [];
  let bunAuditMap = {};
  let auditChainsByPkg = new Map();

  if (project.ecosystem === "npm") {
    const manifestPkgs = parseManifestPackages("npm", manifestRaw);
    const lockPkgs = parseBunLockPackages(readLockAsBunFormat(repoDir));
    if (fs.existsSync(path.join(repoDir, "bun.lock"))) {
      const auditRes = runBunAudit(repoDir);
      bunAuditMap = auditRes.auditMap;
      auditChainsByPkg = auditRes.chainsByPkg;
    }
    allPackages = mergeManifestAndLockfile(manifestPkgs, lockPkgs);
  } else if (project.ecosystem === "Maven") {
    allPackages = resolveMavenDependencyTree(repoDir, manifestRaw);
  } else if (project.ecosystem === "Pub") {
    const manifestPkgs = parseManifestPackages("Pub", manifestRaw);
    const pubLockPath = path.join(repoDir, "pubspec.lock");
    let lockPkgs = [];
    if (fs.existsSync(pubLockPath)) {
      lockPkgs = parsePubspecLockPackages(fs.readFileSync(pubLockPath, "utf8"));
    }
    allPackages = mergeManifestAndLockfile(manifestPkgs, lockPkgs);
  }

  const osvByIdx = await queryOsvBatch(allPackages);

  const vulns = [];
  const vulnRangesByPkg = new Map();
  const osvFixesByPkg = new Map();

  for (const [idx, osvDetails] of osvByIdx.entries()) {
    const pkg = allPackages[idx];
    for (const detail of osvDetails) {
      const ghsaId = detail.id?.startsWith("GHSA-")
        ? detail.id
        : (detail.aliases || []).find((a) => a.startsWith("GHSA-")) || detail.id;
      const cveId =
        (detail.aliases || []).find((a) => a.startsWith("CVE-")) ||
        (detail.id?.startsWith("CVE-") ? detail.id : null);
      const { severity, score } = deriveOsvSeverity(detail);
      const fixedList = extractOsvFixedCandidates(detail, pkg.name);
      if (!osvFixesByPkg.has(pkg.name)) osvFixesByPkg.set(pkg.name, []);
      osvFixesByPkg.get(pkg.name).push(...fixedList);

      vulns.push({
        id: ghsaId || detail.id,
        cveId,
        aliases: detail.aliases || [],
        packageName: pkg.name,
        ecosystem: pkg.ecosystem,
        installedVersion: pkg.cleanVersion,
        fixedVersion: fixedList[fixedList.length - 1] || null,
        severity,
        cvssScore: score,
        summary:
          detail.summary ||
          `${pkg.name}@${pkg.cleanVersion} güvenlik zafiyeti tespit edildi.`,
        details: (detail.details || detail.summary || "").slice(0, 2000),
        publishedAt: detail.published || detail.modified || new Date().toISOString(),
        references: (detail.references || [])
          .slice(0, 6)
          .map((r) => r.url || "")
          .filter(Boolean),
        isDirect: pkg.section !== "overrides" && pkg.section !== "lockfile",
        dependencySection: pkg.section,
        dependencyPath: pkg.dependencyPath,
        pkgRef: pkg,
      });
    }
  }

  // Merge `bun audit --json` advisories
  for (const [pkgName, advList] of Object.entries(bunAuditMap)) {
    if (!Array.isArray(advList)) continue;
    const matchingPkgs = allPackages.filter((p) => p.name === pkgName);
    if (matchingPkgs.length === 0) continue;

    for (const adv of advList) {
      const url = String(adv.url || "");
      const ghsaMatch = url.match(/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})/i);
      const advId = ghsaMatch ? ghsaMatch[1] : `BUN-${adv.id || pkgName}`;
      const vulnRange = String(adv.vulnerable_versions || "").trim();

      if (vulnRange) {
        if (!vulnRangesByPkg.has(pkgName)) vulnRangesByPkg.set(pkgName, []);
        vulnRangesByPkg.get(pkgName).push(vulnRange);
      }

      let affectedInstances = matchingPkgs.filter(
        (p) => !vulnRange || satisfiesSemverRange(p.cleanVersion, vulnRange)
      );
      if (affectedInstances.length === 0) affectedInstances = [matchingPkgs[0]];

      for (const pkg of affectedInstances) {
        const already = vulns.find(
          (v) =>
            v.packageName === pkgName &&
            v.installedVersion === pkg.cleanVersion &&
            (v.id === advId || (v.aliases || []).includes(advId))
        );
        if (already) continue;

        const sev = normalizeSeverity(adv.severity);
        const scoreMap = { CRITICAL: 9.4, HIGH: 7.8, MEDIUM: 5.8, LOW: 3.3 };
        vulns.push({
          id: advId,
          cveId: null,
          aliases: [advId],
          packageName: pkgName,
          ecosystem: "npm",
          installedVersion: pkg.cleanVersion,
          fixedVersion: null,
          severity: sev,
          cvssScore: adv.cvss?.score > 0 ? adv.cvss.score : scoreMap[sev],
          summary: adv.title || `${pkgName}@${pkg.cleanVersion} güvenlik açığı`,
          details: `${adv.title || ""} (Etkilenen aralık: ${vulnRange || "bilinmiyor"})`,
          publishedAt: new Date().toISOString(),
          references: url ? [url] : [],
          isDirect: pkg.section !== "overrides" && pkg.section !== "lockfile",
          dependencySection: pkg.section,
          dependencyPath: pkg.dependencyPath,
          pkgRef: pkg,
        });
      }
    }
  }

  // Optional `flutter pub outdated --json` advisory check if flutter CLI is present
  if (project.ecosystem === "Pub") {
    const fl = runCmd("flutter", ["pub", "outdated", "--json"], repoDir);
    if (fl.status === 0 && fl.stdout) {
      try {
        const outJson = JSON.parse(fl.stdout);
        for (const p of outJson.packages || []) {
          if (!p.isCurrentAffectedByAdvisory && !p.isCurrentRetracted) continue;
          const pkg = allPackages.find((x) => x.name === p.package);
          if (!pkg) continue;
          const already = vulns.some((v) => v.packageName === p.package);
          if (already) continue;
          vulns.push({
            id: `PUB-ADVISORY-${p.package}`,
            cveId: null,
            aliases: [],
            packageName: p.package,
            ecosystem: "Pub",
            installedVersion: pkg.cleanVersion,
            fixedVersion: p.resolvable?.version || p.latest?.version || null,
            severity: "HIGH",
            cvssScore: 7.5,
            summary: `${p.package}@${pkg.cleanVersion} pub.dev güvenlik uyarısı veya retracted sürüm`,
            details: `Önerilen sürüm: ${p.resolvable?.version || p.latest?.version || "bilinmiyor"}`,
            publishedAt: new Date().toISOString(),
            references: [`https://pub.dev/packages/${p.package}`],
            isDirect: pkg.section !== "lockfile",
            dependencySection: pkg.section,
            pkgRef: pkg,
          });
        }
      } catch {
        // Ignore outdated parse errors
      }
    }
  }

  // Resolve verified OSV-clean target versions for every vulnerable package
  const vulnPkgs = new Set(vulns.map((v) => v.pkgRef));
  for (const pkg of vulnPkgs) {
    const pkgVulns = vulns.filter((v) => v.pkgRef === pkg);
    pkg.status = "VULNERABLE";
    pkg.vulnerabilityCount = pkgVulns.length;

    let safeVer = null;
    let latestPublishedVersion = pkg.cleanVersion;
    if (pkg.ecosystem === "npm") {
      const ranges = vulnRangesByPkg.get(pkg.name) || [];
      const osvFixes = (osvFixesByPkg.get(pkg.name) || []).sort(compareSemver);
      safeVer = await resolvePublishedSafeNpmVersion(
        pkg.name,
        pkg.cleanVersion,
        ranges,
        osvFixes
      );
      const { latest } = await fetchNpmPackageMeta(pkg.name);
      latestPublishedVersion = latest || pkg.cleanVersion;
    } else if (pkg.ecosystem === "Maven") {
      const osvFixes = (osvFixesByPkg.get(pkg.name) || []).sort(compareSemver);
      safeVer = await resolvePublishedSafeMavenVersion(
        pkg.name,
        pkg.cleanVersion,
        osvFixes
      );
      const published = await fetchMavenPublishedVersions(pkg.name);
      const nonPre = published
        .filter((v) => !isPrereleaseVersion(v))
        .sort(compareSemver);
      latestPublishedVersion = nonPre[nonPre.length - 1] || pkg.cleanVersion;
    } else {
      const fixes = pkgVulns
        .map((v) => v.fixedVersion)
        .filter(Boolean)
        .sort(compareSemver);
      safeVer = fixes[fixes.length - 1] || null;
      latestPublishedVersion = safeVer || pkg.cleanVersion;
    }

    pkg.latestPublishedVersion = latestPublishedVersion;
    pkg.recommendedSafeVersion = safeVer;
    const riskInfo = classifyUpgradeRisk(pkg.cleanVersion, safeVer);
    pkg.upgradeRisk = riskInfo.risk;
    pkg.upgradeRiskReason = riskInfo.reason;

    for (const v of pkgVulns) {
      v.fixedVersion = safeVer;
      v.upgradeRisk = riskInfo.risk;
      v.upgradeRiskReason = riskInfo.reason;
      delete v.pkgRef;
    }
  }

  const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  vulns.sort(
    (a, b) =>
      (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0) ||
      b.cvssScore - a.cvssScore
  );

  return {
    manifestRaw,
    allPackages,
    vulnerabilities: vulns,
    auditChainsByPkg,
  };
}

function applyNpmActionsToPackageJson(manifestRaw, actions, resolvedLockPkgs) {
  const json = JSON.parse(manifestRaw);
  json.overrides = json.overrides || {};

  // Sync existing overrides floors to the resolved lockfile version if higher (prevents stale lower bounds)
  const lockMap = new Map();
  for (const lp of resolvedLockPkgs || []) {
    const prev = lockMap.get(lp.name);
    if (!prev || compareSemver(lp.cleanVersion, prev) > 0) {
      lockMap.set(lp.name, lp.cleanVersion);
    }
  }
  for (const [ovPkg, ovSpec] of Object.entries(json.overrides)) {
    if (typeof ovSpec !== "string") continue;
    const ovClean = cleanVersionString(ovSpec);
    const resolved = lockMap.get(ovPkg);
    if (resolved && compareSemver(resolved, ovClean) > 0) {
      const prefix = ovSpec.startsWith("^") ? "^" : ovSpec.startsWith("~") ? "~" : "^";
      json.overrides[ovPkg] = `${prefix}${resolved}`;
    }
  }

  for (const act of actions) {
    const pkgName = act.pkgName;
    const safeVersion = act.safeVersion;
    let updatedDirect = false;
    let effectiveSafe = safeVersion;

    for (const sec of ["dependencies", "devDependencies"]) {
      if (json[sec] && typeof json[sec][pkgName] === "string") {
        const oldVal = json[sec][pkgName];
        const prefix = oldVal.startsWith("^")
          ? "^"
          : oldVal.startsWith("~")
            ? "~"
            : "^";
        const oldClean = cleanVersionString(oldVal);
        if (compareSemver(oldClean, safeVersion) < 0) {
          json[sec][pkgName] = `${prefix}${safeVersion}`;
        } else if (compareSemver(oldClean, effectiveSafe) > 0) {
          effectiveSafe = oldClean;
        }
        updatedDirect = true;
      }
    }

    if (
      act.kind === "leaf" &&
      (act.needsOverride || !updatedDirect || json.overrides[pkgName])
    ) {
      json.overrides[pkgName] = `^${effectiveSafe}`;
    }

    // Lockstep peer sync (vitest <-> @vitest/*, react <-> react-dom)
    const family = NPM_LOCKSTEP_FAMILIES.find((fam) => fam.includes(pkgName));
    if (family) {
      const targetMaj = parseSemverParts(safeVersion).major;
      for (const sibling of family) {
        if (sibling === pkgName) continue;
        for (const sec of ["dependencies", "devDependencies"]) {
          if (json[sec] && typeof json[sec][sibling] === "string") {
            const sibRaw = json[sec][sibling];
            const sibClean = cleanVersionString(sibRaw);
            if (
              parseSemverParts(sibClean).major === targetMaj &&
              compareSemver(sibClean, safeVersion) < 0
            ) {
              const prefix = sibRaw.startsWith("^")
                ? "^"
                : sibRaw.startsWith("~")
                  ? "~"
                  : "^";
              json[sec][sibling] = `${prefix}${safeVersion}`;
            }
          }
        }
      }
    }
  }

  if (Object.keys(json.overrides).length === 0) delete json.overrides;
  return JSON.stringify(json, null, 2) + "\n";
}

function verifyNpmRepo(repoDir, verifyCommand, updatePkgs = []) {
  const pm = usesNpmLock(repoDir) ? "npm" : "bun";
  const frozenArgs = pm === "npm" ? ["ci"] : ["install", "--frozen-lockfile"];
  let installOk = false;
  let lastOut = "";
  for (let attempt = 1; attempt <= 2; attempt++) {
    const inst = runCmd(pm, ["install"], repoDir);
    if (inst.status === 0) {
      installOk = true;
      break;
    }
    lastOut = `${inst.stdout || ""}\n${inst.stderr || ""}`.slice(-1000);
  }
  if (!installOk) {
    return { ok: false, reason: `${pm} install başarısız: ${lastOut}` };
  }

  for (const upPkg of updatePkgs) {
    const upRes = runCmd(pm, ["update", upPkg], repoDir);
    if (upRes.status !== 0) {
      return {
        ok: false,
        reason: `${pm} update ${upPkg} başarısız: ${(upRes.stderr || upRes.stdout || "").slice(-600)}`,
      };
    }
  }

  const frozen = runCmd(pm, frozenArgs, repoDir);
  if (frozen.status !== 0) {
    return {
      ok: false,
      reason: `${pm} ${frozenArgs.join(" ")} başarısız: ${(frozen.stderr || frozen.stdout || "").slice(-600)}`,
    };
  }

  if (verifyCommand && verifyCommand.includes("format:check")) {
    runCmd("bunx", ["prettier", "--write", "package.json"], repoDir);
  }

  if (verifyCommand) {
    const check = runShell(verifyCommand, repoDir, { NODE_ENV: "test" });
    if (check.status !== 0) {
      const errTail = `${check.stdout || ""}\n${check.stderr || ""}`.slice(-1000);
      return {
        ok: false,
        reason: `Doğrulama komutu (${verifyCommand}) başarısız: ${errTail}`,
      };
    }
  }

  // Real Next.js / production build verification!
  const pkgJson = JSON.parse(
    fs.readFileSync(path.join(repoDir, "package.json"), "utf8")
  );
  if (pkgJson.scripts?.build) {
    const buildRes = runShell(`${pm} run build`, repoDir, {
      NODE_ENV: "production",
    });
    if (buildRes.status !== 0) {
      const errTail = `${buildRes.stdout || ""}\n${buildRes.stderr || ""}`.slice(-1000);
      return {
        ok: false,
        reason: `Production build (${pm} run build) başarısız: ${errTail}`,
      };
    }
  }

  return { ok: true, reason: "OK" };
}

function applyMavenGroupsToPom(pomRaw, groups) {
  let xml = pomRaw;
  const propMap = new Map();
  const pinCoords = [];

  for (const g of groups) {
    if (g.parentUpgrade && g.targetVersion) {
      xml = xml.replace(/<parent>([\s\S]*?)<\/parent>/, (full) =>
        full.includes("<artifactId>spring-boot-starter-parent</artifactId>")
          ? full.replace(/(<version>)([^<]+)(<\/version>)/, `$1${g.targetVersion}$3`)
          : full
      );
      continue;
    }
    if (g.bomProperty) {
      propMap.set(g.bomProperty, g.targetVersion);
    } else {
      for (const item of g.items) {
        pinCoords.push({
          coord: item.coord,
          version: item.targetVersion,
        });
      }
    }
  }

  if (propMap.size > 0) {
    if (/<properties>[\s\S]*?<\/properties>/.test(xml)) {
      xml = xml.replace(
        /<properties>([\s\S]*?)<\/properties>/,
        (_, inner) => {
          let nextInner = inner;
          for (const [k, v] of propMap.entries()) {
            const tagRe = new RegExp(`<${k}>[^<]*</${k}>`);
            if (tagRe.test(nextInner)) {
              nextInner = nextInner.replace(tagRe, `<${k}>${v}</${k}>`);
            } else {
              nextInner = nextInner.replace(/\s*$/, `\n\t\t<${k}>${v}</${k}>\n\t`);
            }
          }
          return `<properties>${nextInner}</properties>`;
        }
      );
    }
  }

  if (pinCoords.length > 0) {
    for (const pin of pinCoords) {
      const [groupId, artifactId] = pin.coord.split(":");
      const blockXml = `\t\t\t<dependency>\n\t\t\t\t<groupId>${groupId}</groupId>\n\t\t\t\t<artifactId>${artifactId}</artifactId>\n\t\t\t\t<version>${pin.version}</version>\n\t\t\t</dependency>`;

      // Update explicit <dependency> version if present
      xml = xml.replace(/<dependency>[\s\S]*?<\/dependency>/g, (blk) => {
        if (
          blk.includes(`<groupId>${groupId}</groupId>`) &&
          blk.includes(`<artifactId>${artifactId}</artifactId>`) &&
          /<version>[^<]+<\/version>/.test(blk)
        ) {
          return blk.replace(/(<version>)([^<]+)(<\/version>)/, `$1${pin.version}$3`);
        }
        return blk;
      });

      if (/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/.test(xml)) {
        xml = xml.replace(
          /<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/,
          (full, inner) => {
            if (
              inner.includes(`<groupId>${groupId}</groupId>`) &&
              inner.includes(`<artifactId>${artifactId}</artifactId>`)
            ) {
              return full.replace(
                /<dependency>[\s\S]*?<\/dependency>/g,
                (blk) =>
                  blk.includes(`<groupId>${groupId}</groupId>`) &&
                  blk.includes(`<artifactId>${artifactId}</artifactId>`)
                    ? blk.replace(
                        /(<version>)([^<]+)(<\/version>)/,
                        `$1${pin.version}$3`
                      )
                    : blk
              );
            }
            return full.replace("</dependencies>", `${blockXml}\n\t\t</dependencies>`);
          }
        );
      } else {
        const dmBlock = `\t<dependencyManagement>\n\t\t<dependencies>\n${blockXml}\n\t\t</dependencies>\n\t</dependencyManagement>\n\n`;
        xml = xml.replace(/<dependencies>/, `${dmBlock}\t<dependencies>`);
      }
    }
  }

  return xml;
}

function verifyMavenRepo(repoDir) {
  const res = runMavenWithFallback(
    ["-B", "clean", "package", "-DskipTests"],
    repoDir
  );
  if (res.status !== 0) {
    const errTail = `${res.stdout || ""}\n${res.stderr || ""}`.slice(-1200);
    return { ok: false, reason: `Maven build başarısız: ${errTail}` };
  }
  return { ok: true, reason: "OK" };
}

function buildMavenFixGroups(vulnPkgs) {
  const groupMap = new Map();
  for (const vp of vulnPkgs) {
    if (!vp.recommendedSafeVersion) continue;
    let groupKey = vp.name;
    let bomProperty = null;
    if (vp.name.startsWith("org.apache.tomcat.embed:")) {
      groupKey = "bom:tomcat.version";
      bomProperty = "tomcat.version";
    } else if (vp.name.startsWith("io.netty:")) {
      groupKey = "bom:netty.version";
      bomProperty = "netty.version";
    } else if (
      vp.name.startsWith("com.fasterxml.jackson.") ||
      vp.name.startsWith("tools.jackson.")
    ) {
      groupKey = "bom:jackson-bom.version";
      bomProperty = "jackson-bom.version";
    } else if (vp.name.startsWith("org.apache.logging.log4j:")) {
      groupKey = "bom:log4j2.version";
      bomProperty = "log4j2.version";
    } else if (vp.name.startsWith("org.springframework.security:")) {
      groupKey = "bom:spring-security.version";
      bomProperty = "spring-security.version";
    } else if (vp.name.startsWith("org.springframework:")) {
      groupKey = "bom:spring-framework.version";
      bomProperty = "spring-framework.version";
    } else if (vp.name === "com.rabbitmq:amqp-client") {
      groupKey = "bom:rabbit-amqp-client.version";
      bomProperty = "rabbit-amqp-client.version";
    } else if (vp.name.startsWith("ch.qos.logback:")) {
      groupKey = "bom:logback.version";
      bomProperty = "logback.version";
    } else if (vp.name === "org.yaml:snakeyaml") {
      groupKey = "bom:snakeyaml.version";
      bomProperty = "snakeyaml.version";
    } else if (vp.name.startsWith("org.hibernate.orm:")) {
      groupKey = "bom:hibernate.version";
      bomProperty = "hibernate.version";
    } else if (vp.name.startsWith("io.micrometer:micrometer-tracing")) {
      groupKey = "bom:micrometer-tracing.version";
      bomProperty = "micrometer-tracing.version";
    } else if (vp.name.startsWith("io.micrometer:")) {
      groupKey = "bom:micrometer.version";
      bomProperty = "micrometer.version";
    }

    const existing = groupMap.get(groupKey) || {
      key: groupKey,
      bomProperty,
      targetVersion: vp.recommendedSafeVersion,
      items: [],
    };
    if (compareSemver(vp.recommendedSafeVersion, existing.targetVersion) > 0) {
      existing.targetVersion = vp.recommendedSafeVersion;
    }
    existing.items.push({
      coord: vp.name,
      fromVersion: vp.cleanVersion,
      targetVersion: vp.recommendedSafeVersion,
    });
    groupMap.set(groupKey, existing);
  }
  return Array.from(groupMap.values());
}

function getMavenParentSpringBootVersion(pomRaw) {
  const parentMatch = pomRaw.match(/<parent>([\s\S]*?)<\/parent>/);
  if (!parentMatch) return null;
  if (!parentMatch[1].includes("<artifactId>spring-boot-starter-parent</artifactId>")) {
    return null;
  }
  return parentMatch[1].match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
}

function getMavenDirectDependencyVersion(pomRaw, coord) {
  const [groupId, artifactId] = coord.split(":");
  const depsSection = pomRaw.match(/<dependencies>([\s\S]*?)<\/dependencies>/);
  if (!depsSection) return null;
  const re = /<dependency>([\s\S]*?)<\/dependency>/g;
  let m;
  while ((m = re.exec(depsSection[1])) !== null) {
    if (
      m[1].includes(`<groupId>${groupId}</groupId>`) &&
      m[1].includes(`<artifactId>${artifactId}</artifactId>`)
    ) {
      return m[1].match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
    }
  }
  return null;
}

async function checkLiveHttpHealth(url, expectText = null) {
  if (!url) return { ok: true, status: null };
  for (let attempt = 1; attempt <= 6; attempt++) {
    try {
      const resp = await fetch(url, { method: "GET", redirect: "follow" });
      const body = expectText ? await resp.text() : "";
      const textOk = !expectText || body.includes(expectText);
      if (resp.status >= 200 && resp.status < 400 && textOk) {
        return { ok: true, status: resp.status };
      }
      if (attempt === 6) {
        return { ok: false, status: resp.status };
      }
    } catch {
      if (attempt === 6) return { ok: false, status: null };
    }
    await new Promise((r) => setTimeout(r, 5000));
  }
  return { ok: false, status: null };
}

async function waitForDeployAndVerifyHealth(proj, commitSha) {
  const slug = extractGithubRepoSlug(proj.repoUrl);
  if (!slug || !commitSha) {
    return { deployStatus: "SKIPPED", deployUrl: undefined, httpStatus: null };
  }

  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "VulnGuardian-Nightly",
  };
  if (GUARDIAN_GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${GUARDIAN_GITHUB_TOKEN}`;
  }

  const liveEndpoint = LIVE_HEALTH_ENDPOINTS[proj.id];

  if (proj.deployTarget === "Vercel") {
    for (let attempt = 1; attempt <= 24; attempt++) {
      await new Promise((r) => setTimeout(r, 15_000));
      try {
        const depResp = await fetch(
          `https://api.github.com/repos/${slug}/deployments?sha=${encodeURIComponent(commitSha)}&per_page=10`,
          { headers }
        );
        if (!depResp.ok) continue;
        const deployments = await depResp.json();
        if (!Array.isArray(deployments) || deployments.length === 0) {
          if (attempt >= 4) break;
          continue;
        }
        const prodDep =
          deployments.find(
            (d) => String(d.environment || "").toLowerCase() === "production"
          ) || deployments[0];
        const stResp = await fetch(prodDep.statuses_url, { headers });
        if (!stResp.ok) continue;
        const statuses = await stResp.json();
        const latest = Array.isArray(statuses) ? statuses[0] : null;
        if (!latest) continue;

        if (latest.state === "success") {
          const previewOrDepUrl =
            latest.environment_url || latest.target_url || undefined;
          const checkUrl = liveEndpoint?.url || previewOrDepUrl;
          const health = await checkLiveHttpHealth(checkUrl, liveEndpoint?.expectText);
          return {
            deployStatus: health.ok ? "SUCCESS" : "FAILED",
            deployUrl: checkUrl || previewOrDepUrl,
            httpStatus: health.status,
          };
        }
        if (latest.state === "failure" || latest.state === "error") {
          return {
            deployStatus: "FAILED",
            deployUrl: latest.target_url || undefined,
            httpStatus: null,
          };
        }
      } catch {
        // retry
      }
    }
    return { deployStatus: "FAILED", deployUrl: liveEndpoint?.url, httpStatus: null };
  }

  if (proj.deployTarget === "Kubernetes / Server") {
    // Poll GitHub Actions deploy.yml run for head_sha (up to 12 minutes)
    for (let attempt = 1; attempt <= 48; attempt++) {
      await new Promise((r) => setTimeout(r, 15_000));
      try {
        const runsResp = await fetch(
          `https://api.github.com/repos/${slug}/actions/runs?head_sha=${encodeURIComponent(commitSha)}&per_page=5`,
          { headers }
        );
        if (!runsResp.ok) continue;
        const runsData = await runsResp.json();
        const run = (runsData.workflow_runs || [])[0];
        if (!run) {
          if (attempt >= 4) break;
          continue;
        }
        if (run.status === "completed") {
          if (run.conclusion === "success") {
            const health = await checkLiveHttpHealth(
              liveEndpoint?.url,
              liveEndpoint?.expectText
            );
            return {
              deployStatus: health.ok ? "SUCCESS" : "FAILED",
              deployUrl: liveEndpoint?.url || run.html_url,
              httpStatus: health.status,
            };
          }
          return {
            deployStatus: "FAILED",
            deployUrl: run.html_url,
            httpStatus: null,
          };
        }
      } catch {
        // retry
      }
    }
    return { deployStatus: "FAILED", deployUrl: liveEndpoint?.url, httpStatus: null };
  }

  return { deployStatus: "NOT_REQUIRED", deployUrl: undefined, httpStatus: null };
}

async function sendGmail(subject, html, text) {
  if (NO_EMAIL || DRY_RUN) {
    log(`[Mail atlandı (--dry-run/--no-email)] Konu: ${subject}`);
    return { sent: false, reason: "dry-run or no-email" };
  }
  if (!GMAIL_APP_PASSWORD) {
    log(`[UYARI] GMAIL_APP_PASSWORD eksik — mail gönderilemedi: ${subject}`);
    return { sent: false, reason: "GMAIL_APP_PASSWORD missing" };
  }
  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 465,
    secure: true,
    auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD },
  });
  const info = await transporter.sendMail({
    from: `"VulnGuardian Güvenlik" <${GMAIL_USER}>`,
    to: ALERT_EMAIL_TO,
    subject,
    text,
    html,
  });
  log(`Mail gönderildi -> ${ALERT_EMAIL_TO} (${info.messageId})`);
  return { sent: true, messageId: info.messageId };
}

function buildPreAlertHtml(
  findings,
  scannedAtIso,
  totalProjects,
  vulnProjectsCount,
  sevCounts
) {
  const rowsHtml = findings
    .map((f) => {
      const badgeColor =
        f.severity === "CRITICAL"
          ? "#dc2626"
          : f.severity === "HIGH"
            ? "#ea580c"
            : f.severity === "MEDIUM"
              ? "#d97706"
              : "#2563eb";
      const pathText = f.isDirect
        ? "Doğrudan Manifest"
        : f.dependencyPath
          ? `Alt Bağımlılık (${f.dependencyPath})`
          : "Alt Bağımlılık (Lockfile)";
      const targetText = f.recommendedSafeVersion
        ? `<code>${escapeHtml(f.recommendedSafeVersion)}</code>`
        : f.hasParentUpgradeCandidate
          ? `<span style="color:#b45309;">Üst Paket Yükseltilecek (Doğrudan yeni sürüm yok)</span>`
          : `<span style="color:#92400e;font-weight:600;">Yeni Sürüm Yayınlanmadı (Güncellenemiyor)</span><br/><span style="font-size:11px;color:#6b7280;">Son sürüm: ${escapeHtml(f.latestPublishedVersion || f.installedVersion)}</span>`;
      const cveText = f.cveIds.slice(0, 3).map(escapeHtml).join(", ");

      return `<tr>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-weight:600;">${escapeHtml(f.projectName)}</td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><code>${escapeHtml(f.packageName)}</code><br/><span style="font-size:11px;color:#6b7280;">${escapeHtml(pathText)}</span></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><code>${escapeHtml(f.installedVersion)}</code></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;">${targetText}</td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><span style="display:inline-block;padding:2px 8px;border-radius:4px;background:${badgeColor};color:#fff;font-size:11px;font-weight:700;">${escapeHtml(f.severity)}</span></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:12px;">${f.referenceUrl ? `<a href="${escapeHtml(f.referenceUrl)}" style="color:#2563eb;text-decoration:none;">${cveText}</a>` : cveText}<div style="color:#4b5563;margin-top:2px;">${escapeHtml(f.summary.slice(0, 140))}</div></td>
      </tr>`;
    })
    .join("");

  const hasNoNewVersionItems = findings.some(
    (f) => !f.recommendedSafeVersion && !f.hasParentUpgradeCandidate
  );
  const noNewVersionCallout = hasNoNewVersionItems
    ? `<div style="margin:0 0 16px;padding:12px 14px;background:#fffbeb;border:1px solid #fcd34d;border-left:4px solid #d97706;border-radius:6px;font-size:13px;line-height:1.5;color:#78350f;">ℹ️ <strong>Not:</strong> "Yeni Sürüm Yayınlanmadı" olarak işaretlenen paket(ler) için geliştiricisi henüz yeni bir sürüm çıkarmamıştır (bildirimi hata olarak görmüyor veya bilerek güncellemiyor olabilir). Çalışan sistemi etkilememek için başka bir pakete geçiş yapılmayacak; yalnızca yeni sürümü bulunan diğer paketler güncellenecektir.</div>`
    : "";

  return `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
    <div style="background:#111827;color:#ffffff;padding:20px 24px;">
      <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:#f87171;font-weight:700;">VulnGuardian — Ön Uyarı Raporu (Aşama 1/2)</div>
      <h1 style="margin:6px 0 0;font-size:20px;">${findings.length} Pakette Toplam ${Object.values(sevCounts).reduce((a, b) => a + b, 0)} Zafiyet Tespit Edildi</h1>
      <p style="margin:6px 0 0;font-size:13px;color:#d1d5db;">Tarama Zamanı: ${escapeHtml(formatIstanbulDateTime(scannedAtIso))} (TSİ) · ${vulnProjectsCount}/${totalProjects} projede bulgu</p>
    </div>
    <div style="padding:20px 24px;">
      <p style="font-size:13px;margin:0 0 14px;"><strong>CRITICAL:</strong> ${sevCounts.CRITICAL} &nbsp;|&nbsp; <strong>HIGH:</strong> ${sevCounts.HIGH} &nbsp;|&nbsp; <strong>MEDIUM:</strong> ${sevCounts.MEDIUM} &nbsp;|&nbsp; <strong>LOW:</strong> ${sevCounts.LOW}</p>
      <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">Tüm repolar gerçek bağımlılık ağaçları (<code>bun.lock</code>, <code>package-lock.json</code>, <code>mvn dependency:list</code>, <code>pubspec.lock</code>) üzerinden tarandı. Patch/Minor/Major ayrımı yapılmaksızın tüm çözülebilir zafiyetler için tam build, test ve canlı deploy döngüsü başlatıldı; 0 zafiyet ve canlı sağlık doğrulaması tamamlandığında sonuç maili gönderilecektir.</p>
      ${noNewVersionCallout}
      <table style="width:100%;border-collapse:collapse;font-size:13px;text-align:left;">
        <thead><tr style="background:#f9fafb;border-bottom:2px solid #e5e7eb;"><th style="padding:10px;">Proje</th><th style="padding:10px;">Paket / Yol</th><th style="padding:10px;">Mevcut</th><th style="padding:10px;">Hedef Safe</th><th style="padding:10px;">Önem</th><th style="padding:10px;">CVE / GHSA & Özet</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <div style="margin-top:20px;text-align:right;"><a href="${DASHBOARD_URL}" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Komut Merkezini Aç →</a></div>
    </div>
  </div>`;
}

function buildUnpatchableAlertHtml(findings, scannedAtIso, totalProjects) {
  const rowsHtml = findings
    .map((f) => {
      const cveText = f.cveIds.slice(0, 3).map(escapeHtml).join(", ");
      const latestVer = f.latestPublishedVersion || f.installedVersion;
      return `<tr>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-weight:600;">${escapeHtml(f.projectName)}</td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><code>${escapeHtml(f.packageName)}@${escapeHtml(f.installedVersion)}</code></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:12px;color:#92400e;">Yeni sürüm yok<br/><span style="color:#4b5563;">(Son sürüm: <code>${escapeHtml(latestVer)}</code>)</span></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><span style="display:inline-block;padding:2px 8px;border-radius:4px;background:#dc2626;color:#fff;font-size:11px;font-weight:700;">${escapeHtml(f.severity)}</span></td>
        <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:12px;">${f.referenceUrl ? `<a href="${escapeHtml(f.referenceUrl)}" style="color:#2563eb;text-decoration:none;">${cveText}</a>` : cveText}<div style="color:#4b5563;margin-top:2px;">${escapeHtml(f.summary.slice(0, 160))}</div></td>
      </tr>`;
    })
    .join("");

  return `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
    <div style="background:#92400e;color:#ffffff;padding:20px 24px;">
      <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:#fde68a;font-weight:700;">VulnGuardian — Yeni Sürümü Yayınlanmayan Paket Bildirimi</div>
      <h1 style="margin:6px 0 0;font-size:20px;">${findings.length} Paketin Yeni Sürümü Yayınlanmadığı İçin Güncelleme Yapılmadı</h1>
      <p style="margin:6px 0 0;font-size:13px;color:#fef3c7;">Tarama Zamanı: ${escapeHtml(formatIstanbulDateTime(scannedAtIso))} (TSİ) · ${totalProjects} proje tarandı</p>
    </div>
    <div style="padding:20px 24px;">
      <p style="font-size:14px;line-height:1.6;color:#374151;margin-bottom:16px;">Aşağıdaki paket(ler) için resmi paket deposunda zafiyeti kapatan yeni bir sürüm henüz yayınlanmamıştır. Paket geliştiricisi bildirilen durumu gerçek bir hata olarak görmediği için bilerek güncelleme çıkarmıyor olabilir veya yeni sürüm henüz yayınlanmamış olabilir. Farklı bir çalışma sistemini ve mevcut uyumluluğu etkilememek adına <strong>başka bir pakete/kütüphaneye otomatik geçiş yapılmamıştır</strong>; paket mevcut sürümünde korunmuştur. Geliştirici yeni bir güvenli sürüm yayınladığında sistem otomatik güncelleyecektir.</p>
      <table style="width:100%;border-collapse:collapse;font-size:13px;text-align:left;">
        <thead><tr style="background:#f9fafb;border-bottom:2px solid #e5e7eb;"><th style="padding:10px;">Proje</th><th style="padding:10px;">Paket &amp; Mevcut Sürüm</th><th style="padding:10px;">Depodaki Durum</th><th style="padding:10px;">Önem</th><th style="padding:10px;">CVE / GHSA &amp; Özet</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <div style="margin-top:20px;text-align:right;"><a href="${DASHBOARD_URL}" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Komut Merkezini Aç →</a></div>
    </div>
  </div>`;
}

function buildPostDeployHtml(
  projectResults,
  completedAtIso,
  totalBefore,
  totalAfter,
  totalUpgraded
) {
  const allClean =
    totalAfter === 0 && projectResults.every((p) => p.deployStatus !== "FAILED");
  const headerBg = allClean ? "#065f46" : "#92400e";
  const headerAccent = allClean ? "#a7f3d0" : "#fde68a";
  const headerTitle = allClean
    ? "Tüm Güncellemeler Deploy Edildi — Tüm Repolarda 0 Zafiyet ve Tüm Sistemler Sağlıklı"
    : `Yama & Deploy Tamamlandı — ${totalAfter} Zafiyet Kaldı`;

  const cards = projectResults
    .map((p) => {
      const upgraded =
        p.upgradedPackages.length > 0
          ? p.upgradedPackages
              .map(
                (u) =>
                  `<li><code>${escapeHtml(u.packageName)}</code>: <code>${escapeHtml(u.fromVersion)}</code> → <code>${escapeHtml(u.toVersion)}</code></li>`
              )
              .join("")
          : "<li>Bu çalışmada paket yükseltmesi yapılmadı.</li>";
      const blocked =
        p.blockedPackages.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fef2f2;border-left:3px solid #dc2626;font-size:12px;"><strong>Build/Test Kırılması Nedeniyle Engellenen Major/Güvensiz Değişiklikler:</strong><ul>${p.blockedPackages
              .map(
                (b) =>
                  `<li><code>${escapeHtml(b.packageName)}</code> (${escapeHtml(b.fromVersion)} → ${escapeHtml(b.toVersion)}): ${escapeHtml(b.reason.slice(0, 260))}</li>`
              )
              .join("")}</ul></div>`
          : "";
      const noNewVersionList = (p.remainingVulnsList || []).filter(
        (rv) => !rv.fixedVersion
      );
      const otherRemainingList = (p.remainingVulnsList || []).filter((rv) =>
        Boolean(rv.fixedVersion)
      );
      const noNewVersionHtml =
        noNewVersionList.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fffbeb;border-left:3px solid #d97706;font-size:12px;"><strong>Paketin Yeni Sürümü Yayınlanmadığı İçin Güncellenemeyenler (${noNewVersionList.length}):</strong><p style="margin:4px 0 6px;color:#78350f;">Bu paket(ler) için geliştiricisi tarafından henüz yeni bir sürüm yayınlanmamıştır (geliştirici hatanın olmadığını düşünüp bilerek güncellemiyor olabilir). Farklı bir çalışma sistemini etkilememek adına başka bir pakete geçiş yapılmamıştır.</p><ul style="margin:4px 0 0 16px;padding:0;">${noNewVersionList
              .map(
                (rv) =>
                  `<li><code>${escapeHtml(rv.packageName)}@${escapeHtml(rv.installedVersion)}</code> [${escapeHtml(rv.severity)}] (${escapeHtml(rv.id)}) — <span>Yeni sürüm yayınlanmadı</span></li>`
              )
              .join("")}</ul></div>`
          : "";
      const otherRemainingHtml =
        otherRemainingList.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fffbeb;border-left:3px solid #d97706;font-size:12px;"><strong>Yeni Sürümü Bulunup Uyumluluk/Test Nedeniyle Bekletilenler (${otherRemainingList.length}):</strong><ul style="margin:4px 0 0 16px;padding:0;">${otherRemainingList
              .map(
                (rv) =>
                  `<li><code>${escapeHtml(rv.packageName)}@${escapeHtml(rv.installedVersion)}</code> [${escapeHtml(rv.severity)}] (${escapeHtml(rv.id)}) → Hedef sürüm: <code>${escapeHtml(rv.fixedVersion)}</code></li>`
              )
              .join("")}</ul></div>`
          : "";
      const remaining = `${noNewVersionHtml}${otherRemainingHtml}`;
      const deployBadge =
        p.deployStatus === "SUCCESS"
          ? `<span style="color:#065f46;font-weight:700;">✅ Production Deploy & Sağlık Kontrolü Başarılı${p.httpStatus ? ` (HTTP ${p.httpStatus})` : ""}</span>`
          : p.deployStatus === "FAILED"
            ? `<span style="color:#dc2626;font-weight:700;">❌ Deploy Başarısız</span>`
            : `<span style="color:#4b5563;">${escapeHtml(p.deployStatus)}</span>`;

      return `<div style="border:1px solid #e5e7eb;border-radius:8px;padding:14px 16px;margin-bottom:14px;">
        <div style="margin-bottom:8px;"><strong>${escapeHtml(p.projectName)}</strong> &nbsp; <span style="font-size:12px;font-weight:700;padding:2px 8px;border-radius:999px;background:${p.afterVulns === 0 ? "#d1fae5;color:#065f46" : "#fef3c7;color:#92400e"};">Önce: ${p.beforeVulns} → Sonra: ${p.afterVulns}</span></div>
        <div style="font-size:13px;margin-bottom:6px;"><strong>Deploy & Sağlık:</strong> ${deployBadge}${p.deployUrl ? ` · <a href="${escapeHtml(p.deployUrl)}" style="color:#2563eb;">Canlı URL</a>` : ""}${p.commitUrl ? ` · <a href="${escapeHtml(p.commitUrl)}" style="color:#2563eb;">Commit (${escapeHtml(p.commitSha || "main")})</a>` : ""}</div>
        <div style="font-size:13px;"><strong>Yükseltilen Paketler (${p.upgradedPackages.length}):</strong><ul style="margin:4px 0 0 18px;padding:0;">${upgraded}</ul></div>
        ${blocked}
        ${remaining}
      </div>`;
    })
    .join("");

  return `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
    <div style="background:${headerBg};color:#ffffff;padding:20px 24px;">
      <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:${headerAccent};font-weight:700;">VulnGuardian — Deploy Sonrası Doğrulama Raporu (Aşama 2/2)</div>
      <h1 style="margin:6px 0 0;font-size:20px;">${escapeHtml(headerTitle)}</h1>
      <p style="margin:6px 0 0;font-size:13px;color:#e5e7eb;">Tamamlanma Zamanı: ${escapeHtml(formatIstanbulDateTime(completedAtIso))} (TSİ)</p>
    </div>
    <div style="padding:20px 24px;">
      <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">Tüm repolar tekrar klonlanıp gerçek bağımlılık ağaçları (<code>bun.lock</code>, <code>package-lock.json</code>, <code>mvn dependency:list</code>, <code>pubspec.lock</code>) üzerinden yeniden tarandı ve canlı sistem sağlık kontrolleri tamamlandı. Önce: <strong>${totalBefore}</strong> zafiyet → Yükseltilen: <strong>${totalUpgraded}</strong> paket/grup → Kalan: <strong>${totalAfter}</strong> zafiyet.</p>
      ${cards}
      <div style="margin-top:18px;text-align:right;"><a href="${DASHBOARD_URL}/history" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Tarama Geçmişini Gör →</a></div>
    </div>
  </div>`;
}

function findDirectParentsInBunLock(repoDir, leafPkgName, pkgJsonObj) {
  const directParents = new Set();
  const lockRaw = readLockAsBunFormat(repoDir);
  if (!lockRaw) return directParents;

  let parsed;
  try {
    const raw = lockRaw.replace(/,\s*([}\]])/g, "$1");
    parsed = JSON.parse(raw);
  } catch {
    return directParents;
  }

  const entries = parsed?.packages || {};
  const directDeps = new Set([
    ...Object.keys(pkgJsonObj.dependencies || {}),
    ...Object.keys(pkgJsonObj.devDependencies || {}),
  ]);

  const queue = [leafPkgName];
  const visited = new Set([leafPkgName]);
  let depth = 0;

  while (queue.length > 0 && depth < 6) {
    const batch = queue.splice(0, queue.length);
    for (const target of batch) {
      for (const [resKey, val] of Object.entries(entries)) {
        if (!Array.isArray(val) || typeof val[0] !== "string") continue;
        const meta = val[2] && typeof val[2] === "object" ? val[2] : {};
        const hasEdge =
          Boolean(meta.dependencies && Object.prototype.hasOwnProperty.call(meta.dependencies, target)) ||
          Boolean(meta.optionalDependencies && Object.prototype.hasOwnProperty.call(meta.optionalDependencies, target)) ||
          Boolean(meta.peerDependencies && Object.prototype.hasOwnProperty.call(meta.peerDependencies, target));
        if (!hasEdge) continue;

        const topRoot = resKey.startsWith("@")
          ? resKey.split("/").slice(0, 2).join("/")
          : resKey.split("/")[0];
        if (topRoot && directDeps.has(topRoot) && topRoot !== leafPkgName) {
          directParents.add(topRoot);
        }

        const spec = val[0].trim();
        const atIdx = spec.lastIndexOf("@");
        if (atIdx > 0) {
          const ownPkg = spec.slice(0, atIdx);
          if (directDeps.has(ownPkg) && ownPkg !== leafPkgName) {
            directParents.add(ownPkg);
          }
          if (!visited.has(ownPkg)) {
            visited.add(ownPkg);
            queue.push(ownPkg);
          }
        }
      }
    }
    depth++;
  }

  return directParents;
}

async function remediateNpmProject(proj, targetDir, initialScan, blockedPackages) {
  const pkgJsonPath = path.join(targetDir, "package.json");
  const pm = usesNpmLock(targetDir) ? "npm" : "bun";
  const lockFile = npmLockfileName(targetDir);
  const blockedKeys = new Set();
  const upgradedMap = new Map();
  let currentScan = initialScan;

  for (let iter = 1; iter <= 4; iter++) {
    const manifestBeforeIter = fs.readFileSync(pkgJsonPath, "utf8");
    const pkgJsonObj = JSON.parse(manifestBeforeIter);
    const lockPkgs = currentScan.allPackages.filter((p) => p.section === "lockfile");

    const vulnPkgs = currentScan.allPackages.filter((p) => p.status === "VULNERABLE");
    if (vulnPkgs.length === 0) {
      // Even with 0 vulns, sync stale override floors if any
      const synced = applyNpmActionsToPackageJson(manifestBeforeIter, [], lockPkgs);
      if (synced.trim() !== manifestBeforeIter.trim()) {
        fs.writeFileSync(pkgJsonPath, synced, "utf8");
        const vCheck = verifyNpmRepo(targetDir, proj.verifyCommand, []);
        if (!vCheck.ok) {
          runCmd("git", ["checkout", "--", "package.json", lockFile], targetDir);
        }
      }
      break;
    }

    const actionMap = new Map();

    // 1. Direct / Override leaf upgrades + bun update for stuck peerDependencies
    for (const vp of vulnPkgs) {
      if (vp.recommendedSafeVersion) {
        const existingOverride = pkgJsonObj.overrides?.[vp.name];
        const overrideAlreadyHigher =
          typeof existingOverride === "string" &&
          compareSemver(
            cleanVersionString(existingOverride),
            vp.recommendedSafeVersion
          ) >= 0;
        const stuckKey = `bun-update:${vp.name}@${vp.recommendedSafeVersion}`;
        const leafKey = `leaf:${vp.name}@${vp.recommendedSafeVersion}`;

        if ((iter >= 2 || overrideAlreadyHigher) && !blockedKeys.has(stuckKey)) {
          actionMap.set(stuckKey, {
            key: stuckKey,
            kind: "bun-update",
            pkgName: vp.name,
            fromVersion: vp.cleanVersion,
            safeVersion: vp.recommendedSafeVersion,
            needsOverride: true,
          });
        } else if (!blockedKeys.has(leafKey)) {
          const prevAct = actionMap.get(`leaf:${vp.name}`);
          if (
            !prevAct ||
            compareSemver(vp.recommendedSafeVersion, prevAct.safeVersion) > 0
          ) {
            actionMap.set(`leaf:${vp.name}`, {
              key: leafKey,
              kind: "leaf",
              pkgName: vp.name,
              fromVersion: vp.cleanVersion,
              safeVersion: vp.recommendedSafeVersion,
              needsOverride:
                vp.section === "lockfile" || vp.section === "overrides",
            });
          }
        }
      } else {
        // 2. MANUAL_ONLY leaf (e.g. extract-zip@2.0.1) -> find direct/devDependencies parent(s) and upgrade them!
        const parentNames = new Set();
        const chains = currentScan.auditChainsByPkg?.get(vp.name) || [];
        for (const ch of chains) {
          if (ch[0] && ch[0] !== vp.name) parentNames.add(ch[0]);
        }
        for (const lp of currentScan.allPackages) {
          if (lp.name === vp.name && lp.dependencyPath) {
            const top = lp.dependencyPath.startsWith("@")
              ? lp.dependencyPath.split("/").slice(0, 2).join("/")
              : lp.dependencyPath.split("/")[0];
            if (top && top !== vp.name) parentNames.add(top);
          }
        }
        for (const bp of findDirectParentsInBunLock(targetDir, vp.name, pkgJsonObj)) {
          parentNames.add(bp);
        }
        for (const parentName of parentNames) {
          const curSpec =
            pkgJsonObj.dependencies?.[parentName] ||
            pkgJsonObj.devDependencies?.[parentName];
          if (!curSpec) continue;
          const curVer = cleanVersionString(curSpec);
          const { latest } = await fetchNpmPackageMeta(parentName);
          if (latest && compareSemver(latest, curVer) > 0) {
            const pKey = `parent:${parentName}@${latest}`;
            if (!blockedKeys.has(pKey)) {
              actionMap.set(pKey, {
                key: pKey,
                kind: "parent",
                pkgName: parentName,
                fromVersion: curVer,
                safeVersion: latest,
                needsOverride: false,
                updateViaBun: true,
              });
            }
          }
        }
      }
    }

    const actions = Array.from(actionMap.values());
    if (actions.length === 0) break;

    log(
      `[${proj.name}] İterasyon ${iter}: ${actions.length} aksiyon uygulanıyor (${actions.map((a) => `${a.pkgName}:${a.fromVersion}->${a.safeVersion}`).join(", ")})`
    );

    const nextManifest = applyNpmActionsToPackageJson(
      manifestBeforeIter,
      actions,
      lockPkgs
    );
    fs.writeFileSync(pkgJsonPath, nextManifest, "utf8");
    const updateList = actions
      .filter((a) => a.kind === "bun-update" || a.updateViaBun)
      .map((a) => a.pkgName);

    const batchVerify = verifyNpmRepo(targetDir, proj.verifyCommand, updateList);
    if (batchVerify.ok) {
      log(`[${proj.name}] ✅ İterasyon ${iter} doğrulama + build geçti!`);
      for (const a of actions) {
        upgradedMap.set(a.pkgName, {
          packageName: a.pkgName,
          fromVersion: upgradedMap.get(a.pkgName)?.fromVersion || a.fromVersion,
          toVersion: a.safeVersion,
          viaOverride: a.needsOverride,
        });
      }
    } else {
      log(
        `[${proj.name}] ⚠️ İterasyon ${iter} toplu doğrulama hatası; tekil izolasyon başlıyor...`
      );
      runCmd("git", ["checkout", "--", "package.json", lockFile], targetDir);
      const accepted = [];
      for (const act of actions) {
        const candidateList = [...accepted, act];
        fs.writeFileSync(
          pkgJsonPath,
          applyNpmActionsToPackageJson(manifestBeforeIter, candidateList, lockPkgs),
          "utf8"
        );
        const candUpdates = candidateList
          .filter((a) => a.kind === "bun-update" || a.updateViaBun)
          .map((a) => a.pkgName);
        const singleCheck = verifyNpmRepo(targetDir, proj.verifyCommand, candUpdates);
        if (singleCheck.ok) {
          accepted.push(act);
          upgradedMap.set(act.pkgName, {
            packageName: act.pkgName,
            fromVersion: upgradedMap.get(act.pkgName)?.fromVersion || act.fromVersion,
            toVersion: act.safeVersion,
            viaOverride: act.needsOverride,
          });
          log(`  ✓ ${act.pkgName} -> ${act.safeVersion} geçti`);
        } else {
          blockedKeys.add(act.key);
          blockedPackages.push({
            packageName: act.pkgName,
            fromVersion: act.fromVersion,
            toVersion: act.safeVersion,
            reason: singleCheck.reason,
          });
          log(`  ✗ ${act.pkgName} -> ${act.safeVersion} ENGELLENDİ`);
          runCmd("git", ["checkout", "--", "package.json", lockFile], targetDir);
          if (accepted.length > 0) {
            fs.writeFileSync(
              pkgJsonPath,
              applyNpmActionsToPackageJson(manifestBeforeIter, accepted, lockPkgs),
              "utf8"
            );
            runCmd(pm, ["install"], targetDir);
            for (const ua of accepted.filter(
              (x) => x.kind === "bun-update" || x.updateViaBun
            )) {
              runCmd(pm, ["update", ua.pkgName], targetDir);
            }
          }
        }
      }
    }

    // Re-scan after iteration
    currentScan = await scanClonedProject(proj, targetDir);
    log(
      `[${proj.name}] İterasyon ${iter} sonrası kalan zafiyet: ${currentScan.vulnerabilities.length}`
    );
    if (currentScan.vulnerabilities.length === 0) break;
    const diff = runCmd("git", ["status", "--porcelain", "package.json", lockFile], targetDir);
    if (!(diff.stdout || "").trim() && actions.every((a) => blockedKeys.has(a.key))) {
      break;
    }
  }

  return Array.from(upgradedMap.values());
}

async function remediateMavenProject(proj, targetDir, initialScan, blockedPackages) {
  const pomPath = path.join(targetDir, "pom.xml");
  const blockedGroupKeys = new Set();
  const upgradedMap = new Map();
  let currentScan = initialScan;

  for (let iter = 1; iter <= 3; iter++) {
    const vulnPkgs = currentScan.allPackages.filter((p) => p.status === "VULNERABLE");
    if (vulnPkgs.length === 0) break;

    const pomBefore = fs.readFileSync(pomPath, "utf8");
    const groups = buildMavenFixGroups(vulnPkgs).filter(
      (g) => !blockedGroupKeys.has(g.key)
    );

    // If normal BOM/direct fixes do not cover some vulnerable packages, trace transitive -> direct parent
    if (groups.length === 0) {
      const parentsByCoord = resolveMavenDependencyParents(targetDir);
      const triedParents = new Set();
      for (const vp of vulnPkgs) {
        const directParents = parentsByCoord.get(vp.name) || new Set();
        for (const parentCoord of directParents) {
          if (triedParents.has(parentCoord)) continue;
          triedParents.add(parentCoord);
          const explicitVer = getMavenDirectDependencyVersion(pomBefore, parentCoord);
          if (!explicitVer) continue;
          const published = await fetchMavenPublishedVersions(parentCoord);
          const newer = published
            .filter((v) => !isPrereleaseVersion(v) && compareSemver(v, explicitVer) > 0)
            .sort(compareSemver);
          const nextVer = newer[newer.length - 1];
          const gKey = `direct-parent:${parentCoord}`;
          if (nextVer && !blockedGroupKeys.has(gKey)) {
            groups.push({
              key: gKey,
              bomProperty: null,
              targetVersion: nextVer,
              items: [{ coord: parentCoord, fromVersion: explicitVer, targetVersion: nextVer }],
            });
          }
        }
      }

      // Also consider spring-boot-starter-parent upgrade if still no groups and a newer stable Boot exists
      if (groups.length === 0) {
        const curBoot = getMavenParentSpringBootVersion(pomBefore);
        const parentKey = "parent:spring-boot-starter-parent";
        const hasManagedTransitive = vulnPkgs.some(
          (vp) =>
            vp.recommendedSafeVersion &&
            vp.section === "lockfile"
        );
        if (curBoot && hasManagedTransitive && !blockedGroupKeys.has(parentKey)) {
          const bootVersions = await fetchMavenPublishedVersions(
            "org.springframework.boot:spring-boot-starter-parent"
          );
          const newerBoot = bootVersions
            .filter((v) => !isPrereleaseVersion(v) && compareSemver(v, curBoot) > 0)
            .sort(compareSemver);
          const targetBoot =
            newerBoot.find(
              (v) => parseSemverParts(v).major === parseSemverParts(curBoot).major
            ) || newerBoot[0];
          if (targetBoot) {
            groups.push({
              key: parentKey,
              parentUpgrade: true,
              bomProperty: null,
              targetVersion: targetBoot,
              items: [
                {
                  coord: "org.springframework.boot:spring-boot-starter-parent",
                  fromVersion: curBoot,
                  targetVersion: targetBoot,
                },
              ],
            });
          }
        }
      }
    }

    if (groups.length === 0) break;

    log(
      `[${proj.name}] İterasyon ${iter}: ${groups.length} Maven grubu uygulanıyor (${groups.map((g) => `${g.key}->${g.targetVersion}`).join(", ")})`
    );

    fs.writeFileSync(pomPath, applyMavenGroupsToPom(pomBefore, groups), "utf8");
    const batchCheck = verifyMavenRepo(targetDir);
    if (batchCheck.ok) {
      log(`[${proj.name}] ✅ Maven build geçti!`);
      for (const g of groups) {
        for (const item of g.items) {
          upgradedMap.set(item.coord, {
            packageName: item.coord,
            fromVersion: upgradedMap.get(item.coord)?.fromVersion || item.fromVersion,
            toVersion: item.targetVersion,
            viaOverride: Boolean(g.bomProperty),
          });
        }
      }
    } else {
      log(`[${proj.name}] ⚠️ Toplu Maven build hatası; grup bazlı izolasyon başlıyor...`);
      runCmd("git", ["checkout", "--", "pom.xml"], targetDir);
      const accepted = [];
      for (const g of groups) {
        const cand = [...accepted, g];
        fs.writeFileSync(pomPath, applyMavenGroupsToPom(pomBefore, cand), "utf8");
        const singleCheck = verifyMavenRepo(targetDir);
        if (singleCheck.ok) {
          accepted.push(g);
          for (const item of g.items) {
            upgradedMap.set(item.coord, {
              packageName: item.coord,
              fromVersion: upgradedMap.get(item.coord)?.fromVersion || item.fromVersion,
              toVersion: item.targetVersion,
              viaOverride: Boolean(g.bomProperty),
            });
          }
          log(`  ✓ ${g.key} -> ${g.targetVersion} geçti`);
        } else {
          blockedGroupKeys.add(g.key);
          for (const item of g.items) {
            blockedPackages.push({
              packageName: item.coord,
              fromVersion: item.fromVersion,
              toVersion: item.targetVersion,
              reason: singleCheck.reason,
            });
          }
          log(`  ✗ ${g.key} -> ${g.targetVersion} ENGELLENDİ`);
          runCmd("git", ["checkout", "--", "pom.xml"], targetDir);
          if (accepted.length > 0) {
            fs.writeFileSync(
              pomPath,
              applyMavenGroupsToPom(pomBefore, accepted),
              "utf8"
            );
          }
        }
      }
      if (accepted.length === 0) break;
    }

    currentScan = await scanClonedProject(proj, targetDir);
    log(
      `[${proj.name}] İterasyon ${iter} sonrası kalan zafiyet: ${currentScan.vulnerabilities.length}`
    );
    if (currentScan.vulnerabilities.length === 0) break;
  }

  return Array.from(upgradedMap.values());
}

async function remediatePubProject(proj, targetDir, initialScan, blockedPackages) {
  const vulnPkgs = initialScan.allPackages.filter((p) => p.status === "VULNERABLE");
  if (vulnPkgs.length === 0) return [];

  const upRes = runCmd("flutter", ["pub", "upgrade", "--major-versions"], targetDir);
  if (upRes.status !== 0) {
    runCmd("git", ["checkout", "--", "pubspec.yaml", "pubspec.lock"], targetDir);
    blockedPackages.push({
      packageName: "pubspec",
      fromVersion: "current",
      toVersion: "latest",
      reason: `flutter pub upgrade başarısız: ${(upRes.stderr || upRes.stdout || "").slice(-600)}`,
    });
    return [];
  }

  const verifyRes = runShell(proj.verifyCommand || "flutter analyze --no-fatal-infos && flutter test", targetDir);
  if (verifyRes.status !== 0) {
    runCmd("git", ["checkout", "--", "pubspec.yaml", "pubspec.lock"], targetDir);
    blockedPackages.push({
      packageName: "pubspec",
      fromVersion: "current",
      toVersion: "latest",
      reason: `Flutter doğrulama başarısız: ${(verifyRes.stderr || verifyRes.stdout || "").slice(-800)}`,
    });
    return [];
  }

  const post = await scanClonedProject(proj, targetDir);
  const upgraded = [];
  for (const vp of vulnPkgs) {
    const nowPkg = post.allPackages.find((p) => p.name === vp.name);
    if (nowPkg && nowPkg.cleanVersion !== vp.cleanVersion) {
      upgraded.push({
        packageName: vp.name,
        fromVersion: vp.cleanVersion,
        toVersion: nowPkg.cleanVersion,
      });
    }
  }
  return upgraded;
}

async function main() {
  const state = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
  const prevProjects = state.projects || [];
  const prevTotalVulns = prevProjects.reduce(
    (acc, p) =>
      acc + (Array.isArray(p.vulnerabilities) ? p.vulnerabilities.length : 0),
    0
  );
  const hadOpenVulnsBefore =
    prevTotalVulns > 0 ||
    prevProjects.some((p) => p.status === "VULNERABLE") ||
    (state.scanHistory?.[0]?.remainingVulnCount || 0) > 0;
  const prevOpenFindingKeys = new Set(
    (state.scanHistory?.[0]?.findings || [])
      .filter((f) => !f.fixedInThisRun)
      .map(
        (f) =>
          `${f.projectName}|${f.packageName}|${[...(f.cveIds || [])].sort().join(",")}`
      )
  );
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "vuln-guardian-nightly-"));
  log(`Çalışma dizini: ${workDir} (DRY_RUN=${DRY_RUN}, hadOpenVulnsBefore=${hadOpenVulnsBefore})`);

  try {
    const preScanData = new Map();
    const preScanProjects = [];
    const postScanProjects = [];
    const emailFindings = [];
    const postDeployResults = [];
    const newRemediations = [];
    const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    const clonedDirs = new Map();

    // === STAGE 1: Clone & Real Dependency Tree Scan across ALL repos ===
    for (const proj of state.projects) {
      const slug = extractGithubRepoSlug(proj.repoUrl);
      if (!slug) continue;
      const cloneUrl = GUARDIAN_GITHUB_TOKEN
        ? `https://x-access-token:${GUARDIAN_GITHUB_TOKEN}@github.com/${slug}.git`
        : `https://github.com/${slug}.git`;
      const targetDir = path.join(workDir, proj.id);
      log(`Klonlanıyor: ${slug} -> ${targetDir}`);
      const cloneRes = runCmd("git", ["clone", "--depth", "1", cloneUrl, targetDir], workDir);
      if (cloneRes.status !== 0) {
        // Diğer projelerin taraması sürsün; iş sonunda başarısız işaretlenir.
        console.error(
          `[nightly-guardian] git clone başarısız (${slug}): ${cloneRes.stderr || cloneRes.stdout}`
        );
        process.exitCode = 1;
        continue;
      }
      clonedDirs.set(proj.id, { targetDir, slug, cloneUrl });

      const scanRes = await scanClonedProject(proj, targetDir);
      log(
        `[Ön Tarama] ${proj.name}: ${scanRes.allPackages.length} gerçek çözülmüş paket -> ${scanRes.vulnerabilities.length} zafiyet`
      );
      preScanData.set(proj.id, scanRes);

      preScanProjects.push({
        ...proj,
        manifestRaw: scanRes.manifestRaw,
        packages: compactPackagesForState(scanRes.allPackages.map((p) => ({ ...p }))),
        vulnerabilities: [...scanRes.vulnerabilities],
      });

      for (const v of scanRes.vulnerabilities) {
        sevCounts[v.severity] = (sevCounts[v.severity] || 0) + 1;
      }

      const vulnPkgs = scanRes.allPackages.filter((p) => p.status === "VULNERABLE");
      const pkgJsonObj =
        proj.ecosystem === "npm" ? JSON.parse(scanRes.manifestRaw) : null;
      for (const pkg of vulnPkgs) {
        const pkgVulns = scanRes.vulnerabilities.filter(
          (v) => v.packageName === pkg.name && v.installedVersion === pkg.cleanVersion
        );
        const top = pkgVulns[0];
        if (!top) continue;
        let hasParentUpgradeCandidate = false;
        if (!pkg.recommendedSafeVersion && proj.ecosystem === "npm" && pkgJsonObj) {
          const parents = findDirectParentsInBunLock(
            targetDir,
            pkg.name,
            pkgJsonObj
          );
          hasParentUpgradeCandidate = parents.size > 0;
        }
        emailFindings.push({
          projectName: proj.name,
          packageName: pkg.name,
          dependencyPath: pkg.dependencyPath,
          isDirect: pkg.section !== "overrides" && pkg.section !== "lockfile",
          installedVersion: pkg.cleanVersion,
          latestPublishedVersion: pkg.latestPublishedVersion || pkg.cleanVersion,
          hasParentUpgradeCandidate,
          recommendedSafeVersion: pkg.recommendedSafeVersion,
          severity: top.severity,
          cveIds: Array.from(new Set(pkgVulns.map((x) => x.cveId || x.id))),
          summary: top.summary,
          referenceUrl: top.references[0],
        });
      }
    }

    const totalInitialVulns = preScanProjects.reduce(
      (acc, p) => acc + p.vulnerabilities.length,
      0
    );
    const vulnerableProjectsCount = preScanProjects.filter(
      (p) => p.vulnerabilities.length > 0
    ).length;

    if (totalInitialVulns === 0) {
      // Klonlanamayan proje varsa "hepsi düzeldi" denmez.
      const recovered =
        hadOpenVulnsBefore && preScanProjects.length === state.projects.length;
      const nowIso = new Date().toISOString();
      const recoveryResults = [];
      for (let i = 0; i < state.projects.length; i++) {
        const proj = state.projects[i];
        const pre = preScanProjects.find((x) => x.id === proj.id);
        if (!pre) continue;
        const liveEndpoint = LIVE_HEALTH_ENDPOINTS[proj.id];
        let deployResult = {
          deployStatus: "NOT_REQUIRED",
          deployUrl: liveEndpoint?.url,
          httpStatus: null,
        };
        if (liveEndpoint) {
          const health = await checkLiveHttpHealth(
            liveEndpoint.url,
            liveEndpoint.expectText
          );
          deployResult = {
            deployStatus: health.ok ? "SUCCESS" : "FAILED",
            deployUrl: liveEndpoint.url,
            httpStatus: health.status,
          };
        }
        state.projects[i] = {
          ...proj,
          manifestRaw: pre.manifestRaw,
          lastScanAt: nowIso,
          nextScanAt: computeNextDailyScanIso(proj.dailyScanTime || "20:30"),
          status: "HEALTHY",
          packages: pre.packages,
          vulnerabilities: [],
        };
        recoveryResults.push({
          projectId: proj.id,
          projectName: proj.name,
          repoUrl: proj.repoUrl,
          beforeVulns: Array.isArray(proj.vulnerabilities)
            ? proj.vulnerabilities.length
            : 0,
          afterVulns: 0,
          upgradedPackages: [],
          blockedPackages: [],
          remainingVulnsList: [],
          deployStatus: deployResult.deployStatus,
          deployUrl: deployResult.deployUrl,
          httpStatus: deployResult.httpStatus,
        });
      }
      state.lastGlobalScanAt = nowIso;
      const cleanHistoryEntry = {
        id: `scan-run-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: nowIso,
        dateKey: toIstanbulDateKey(nowIso),
        trigger: "SCHEDULED_CRON",
        triggerLabel:
          "Her Akşam 20:30 Otonom Tam Ağaç Tarama, Build & Deploy (GitHub Actions)",
        outcome: "CLEAN_NO_ISSUES",
        verdictTitle: recovered
          ? "Tüm Sistemler Temiz — 0 Zafiyet Doğrulandı"
          : "Tüm Repolar Temiz (0 Zafiyet)",
        dailyNote: recovered
          ? `Önceki taramada açık bulunan ${prevTotalVulns} zafiyet çözüldü; ${preScanProjects.length} repoda tam ağaç taraması ve canlı sağlık kontrolleri 0 zafiyet ile geçti.`
          : `${preScanProjects.length} repoda tam ağaç taraması tamamlandı; 0 zafiyet.`,
        notes: recoveryResults.map(
          (p) =>
            `${p.projectName}: 0 zafiyet (Sağlık: ${p.deployStatus}${p.httpStatus ? ` HTTP ${p.httpStatus}` : ""})`
        ),
        scannedProjectsCount: state.projects.length,
        totalPackagesScanned: state.projects.reduce(
          (a, p) => a + (p.packages?.length || 0),
          0
        ),
        detectedVulnCount: 0,
        detectedPackageCount: 0,
        fixedPackageCount: 0,
        remainingVulnCount: 0,
        projectSummaries: state.projects.map((p) => ({
          projectId: p.id,
          projectName: p.name,
          ecosystem: p.ecosystem || "npm",
          totalPackages: p.packages?.length || 0,
          detectedVulnCount: 0,
          fixedPackageCount: 0,
          remainingVulnCount: 0,
          status: "CLEAN",
        })),
        findings: [],
        fixes: [],
      };
      state.scanHistory = [cleanHistoryEntry, ...(state.scanHistory || [])].slice(
        0,
        90
      );

      if (!DRY_RUN) {
        fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", "utf8");
        if (process.env.GITHUB_ACTIONS === "true") {
          runCmd("git", ["config", "user.name", "VulnGuardian Bot"], REPO_ROOT);
          runCmd(
            "git",
            ["config", "user.email", "vuln-guardian@users.noreply.github.com"],
            REPO_ROOT
          );
          runCmd("git", ["add", "src/data/guardian-state.json"], REPO_ROOT);
          const stDiff = runCmd(
            "git",
            ["status", "--porcelain", "src/data/guardian-state.json"],
            REPO_ROOT
          );
          if ((stDiff.stdout || "").trim()) {
            runCmd(
              "git",
              [
                "commit",
                "-m",
                "chore(state): nightly clean verification sync [skip ci]",
              ],
              REPO_ROOT
            );
            runCmd("git", ["push", "origin", "main"], REPO_ROOT);
          }
        }
      }

      if (recovered) {
        log(
          `Durum geçişi tespit edildi (VULNERABLE -> 0 zafiyet). Kurtarma maili gönderiliyor...`
        );
        const recSubject = `[VulnGuardian] ✅ Tüm Sistemler Güncellendi, Deploy Edildi ve Güvenli (0 Zafiyet)`;
        const recText = [
          `VulnGuardian Doğrulama Raporu (${formatIstanbulDateTime(nowIso)} TSİ)`,
          `Önceki açık zafiyet: ${prevTotalVulns} | Güncel zafiyet: 0`,
          ...recoveryResults.map(
            (p) =>
              `[${p.projectName}] 0 zafiyet | Sağlık: ${p.deployStatus}${p.httpStatus ? ` (HTTP ${p.httpStatus})` : ""}`
          ),
        ].join("\n");
        await sendGmail(
          recSubject,
          buildPostDeployHtml(
            recoveryResults,
            nowIso,
            prevTotalVulns,
            0,
            0
          ),
          recText
        );
      } else {
        log(`Taranan ${preScanProjects.length} projede 0 zafiyet (önceki durum da sağlıklı). Mail gönderilmiyor.`);
      }
      return;
    }

    // Check if there is at least one actionable automated upgrade before sending Email #1
    const hasActionableUpgrade = preScanProjects.some((p) => {
      if (!p.autoRemediate || p.vulnerabilities.length === 0) return false;
      const scanRes = preScanData.get(p.id);
      if (!scanRes) return false;
      const vulnPkgs = scanRes.allPackages.filter((k) => k.status === "VULNERABLE");
      if (vulnPkgs.some((k) => Boolean(k.recommendedSafeVersion))) return true;
      if (p.ecosystem === "npm") {
        const repoInfo = clonedDirs.get(p.id);
        if (!repoInfo) return false;
        const pkgJsonObj = JSON.parse(scanRes.manifestRaw);
        return vulnPkgs.some((vp) => {
          const parents = findDirectParentsInBunLock(
            repoInfo.targetDir,
            vp.name,
            pkgJsonObj
          );
          return parents.size > 0;
        });
      }
      return false;
    });

    if (!hasActionableUpgrade) {
      const nowIso = new Date().toISOString();
      const currOpenFindingKeys = new Set(
        emailFindings.map(
          (f) =>
            `${f.projectName}|${f.packageName}|${[...(f.cveIds || [])].sort().join(",")}`
        )
      );
      const isSameAsPrev =
        currOpenFindingKeys.size === prevOpenFindingKeys.size &&
        Array.from(currOpenFindingKeys).every((k) => prevOpenFindingKeys.has(k));

      for (let i = 0; i < state.projects.length; i++) {
        const pre = preScanProjects.find((x) => x.id === state.projects[i].id);
        if (!pre) continue;
        state.projects[i] = {
          ...state.projects[i],
          manifestRaw: pre.manifestRaw,
          lastScanAt: nowIso,
          nextScanAt: computeNextDailyScanIso(state.projects[i].dailyScanTime || "20:30"),
          status: pre.vulnerabilities.length > 0 ? "VULNERABLE" : "HEALTHY",
          packages: pre.packages,
          vulnerabilities: pre.vulnerabilities,
        };
      }
      state.lastGlobalScanAt = nowIso;
      const unpatchHistory = {
        id: `scan-run-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: nowIso,
        dateKey: toIstanbulDateKey(nowIso),
        trigger: "SCHEDULED_CRON",
        triggerLabel:
          "Her Akşam 20:30 Otonom Tam Ağaç Tarama (GitHub Actions)",
        outcome: "ISSUES_REMAINING",
        verdictTitle: `${totalInitialVulns} Zafiyet Güncellenemedi (Paketin Yeni Sürümü Yayınlanmadı)`,
        dailyNote: `${preScanProjects.length} repoda tam ağaç taraması (${totalInitialVulns} bulgu). İlgili paket(ler) için geliştirici tarafından yeni bir sürüm yayınlanmadığından ve çalışan sistemi etkilememek için başka pakete geçilmediğinden güncelleme yapılmadı.`,
        notes: preScanProjects.map((p) =>
          p.vulnerabilities.length > 0
            ? `${p.name}: ${p.vulnerabilities.length} zafiyet (Paketin yeni sürümü yayınlanmadı — güncellenmedi)`
            : `${p.name}: 0 zafiyet`
        ),
        scannedProjectsCount: state.projects.length,
        totalPackagesScanned: state.projects.reduce(
          (a, p) => a + (p.packages?.length || 0),
          0
        ),
        detectedVulnCount: totalInitialVulns,
        detectedPackageCount: emailFindings.length,
        fixedPackageCount: 0,
        remainingVulnCount: totalInitialVulns,
        projectSummaries: state.projects.map((p) => ({
          projectId: p.id,
          projectName: p.name,
          ecosystem: p.ecosystem || "npm",
          totalPackages: p.packages?.length || 0,
          detectedVulnCount: p.vulnerabilities.length,
          fixedPackageCount: 0,
          remainingVulnCount: p.vulnerabilities.length,
          status: p.vulnerabilities.length > 0 ? "VULNERABLE" : "CLEAN",
        })),
        findings: emailFindings.map((f) => ({
          projectId:
            state.projects.find((x) => x.name === f.projectName)?.id || f.projectName,
          projectName: f.projectName,
          packageName: f.packageName,
          installedVersion: f.installedVersion,
          recommendedSafeVersion: f.recommendedSafeVersion,
          cveIds: f.cveIds,
          severity: f.severity,
          fixedInThisRun: false,
        })),
        fixes: [],
      };
      state.scanHistory = [unpatchHistory, ...(state.scanHistory || [])].slice(0, 90);

      if (!DRY_RUN) {
        fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", "utf8");
        if (process.env.GITHUB_ACTIONS === "true") {
          runCmd("git", ["config", "user.name", "VulnGuardian Bot"], REPO_ROOT);
          runCmd(
            "git",
            ["config", "user.email", "vuln-guardian@users.noreply.github.com"],
            REPO_ROOT
          );
          runCmd("git", ["add", "src/data/guardian-state.json"], REPO_ROOT);
          const stDiff = runCmd(
            "git",
            ["status", "--porcelain", "src/data/guardian-state.json"],
            REPO_ROOT
          );
          if ((stDiff.stdout || "").trim()) {
            runCmd(
              "git",
              [
                "commit",
                "-m",
                "chore(state): nightly scan sync (unpatchable findings) [skip ci]",
              ],
              REPO_ROOT
            );
            runCmd("git", ["push", "origin", "main"], REPO_ROOT);
          }
        }
      }

      if (!isSameAsPrev) {
        const impactedNames = Array.from(
          new Set(emailFindings.map((f) => f.projectName))
        );
        const subject = `[VulnGuardian] ℹ️ ${totalInitialVulns} Zafiyet İçin Paketin Yeni Sürümü Yayınlanmadı — Güncelleme Yapılmadı (${impactedNames.join(", ")})`;
        const text = [
          `VulnGuardian Yeni Sürümü Yayınlanmayan Paket Bildirimi (${formatIstanbulDateTime(nowIso)} TSİ)`,
          `Aşağıdaki paket(ler) için resmi paket deposunda zafiyeti kapatan yeni bir sürüm henüz yayınlanmamıştır.`,
          `Paket geliştiricisi bildirilen durumu gerçek bir hata olarak görmediği için bilerek güncelleme çıkarmıyor olabilir veya yeni sürüm henüz yayınlanmamış olabilir.`,
          `Farklı bir çalışma sistemini ve mevcut uyumluluğu etkilememek adına başka bir pakete/kütüphaneye otomatik geçiş yapılmamıştır.`,
          "",
          ...emailFindings.map(
            (f) =>
              `- [${f.severity}] ${f.projectName} | ${f.packageName}@${f.installedVersion} | Depodaki son sürüm: ${f.latestPublishedVersion || f.installedVersion} (yeni sürüm yok) (${f.cveIds.join(", ")})`
          ),
        ].join("\n");
        await sendGmail(
          subject,
          buildUnpatchableAlertHtml(emailFindings, nowIso, state.projects.length),
          text
        );
      } else {
        log(
          "Aynı yeni sürümü yayınlanmamış paket/CVE kümesi daha önce bildirildi; tekrarlayan uyarı maili atlandı."
        );
      }
      return;
    }

    // === STAGE 2: Email #1 (Pre-Remediation Alert) ===
    const impactedNames = Array.from(new Set(emailFindings.map((f) => f.projectName)));
    const hasNoNewVersionInPre = emailFindings.some(
      (f) => !f.recommendedSafeVersion && !f.hasParentUpgradeCandidate
    );
    const preSubject = `[VulnGuardian] ⚠️ ${totalInitialVulns} Zafiyet Tespit Edildi (${impactedNames.join(", ")}) — Otomatik Yama Başlatıldı`;
    const preText = [
      `VulnGuardian Ön Uyarı Raporu (${formatIstanbulDateTime(new Date().toISOString())} TSİ)`,
      `Toplam ${totalInitialVulns} zafiyet (${vulnerableProjectsCount}/${preScanProjects.length} proje)`,
      ...(hasNoNewVersionInPre
        ? [
            "Not: Bazı paketler için geliştiricisi henüz yeni bir sürüm yayınlamamıştır (bilerek güncellemiyor olabilir). Sistem davranışını etkilememek için başka bir pakete geçiş yapılmayacaktır.",
          ]
        : []),
      ...emailFindings.map(
        (f) =>
          `- [${f.severity}] ${f.projectName} | ${f.packageName}@${f.installedVersion} -> ${f.recommendedSafeVersion || (f.hasParentUpgradeCandidate ? "Üst Paket Yükseltilecek" : "Yeni Sürüm Yayınlanmadı — Güncellenemiyor")}`
      ),
    ].join("\n");
    await sendGmail(
      preSubject,
      buildPreAlertHtml(
        emailFindings,
        new Date().toISOString(),
        preScanProjects.length,
        vulnerableProjectsCount,
        sevCounts
      ),
      preText
    );

    // === STAGE 3 & 4: Iterative Remediation + Real Build + Deploy + Live Health + Post-Deploy Re-Scan ===
    for (let i = 0; i < state.projects.length; i++) {
      const proj = state.projects[i];
      const pre = preScanProjects.find((x) => x.id === proj.id);
      const initialScan = preScanData.get(proj.id);
      const repoInfo = clonedDirs.get(proj.id);
      if (!pre || !initialScan || !repoInfo) continue;

      const { targetDir, slug, cloneUrl } = repoInfo;
      const beforeVulns = pre.vulnerabilities.length;
      const blockedPackages = [];
      let upgradedPackages = [];
      let commitSha;
      let commitUrl;
      let deployResult = {
        deployStatus: "NOT_REQUIRED",
        deployUrl: undefined,
        httpStatus: null,
      };

      if (!DRY_RUN && proj.autoRemediate) {
        if (proj.ecosystem === "npm") {
          upgradedPackages = await remediateNpmProject(
            proj,
            targetDir,
            initialScan,
            blockedPackages
          );
        } else if (proj.ecosystem === "Maven") {
          upgradedPackages = await remediateMavenProject(
            proj,
            targetDir,
            initialScan,
            blockedPackages
          );
        } else if (proj.ecosystem === "Pub") {
          upgradedPackages = await remediatePubProject(
            proj,
            targetDir,
            initialScan,
            blockedPackages
          );
        }

        const gitDiff = runCmd("git", ["status", "--porcelain"], targetDir);
        if ((gitDiff.stdout || "").trim().length > 0 && GUARDIAN_GITHUB_TOKEN) {
          runCmd("git", ["config", "user.name", "VulnGuardian Bot"], targetDir);
          runCmd(
            "git",
            ["config", "user.email", "vuln-guardian@users.noreply.github.com"],
            targetDir
          );
          const filesToStage =
            proj.ecosystem === "npm"
              ? ["package.json", npmLockfileName(targetDir)]
              : proj.ecosystem === "Maven"
                ? ["pom.xml"]
                : ["pubspec.yaml", "pubspec.lock"];
          runCmd("git", ["add", ...filesToStage], targetDir);
          const summaryMsg =
            upgradedPackages
              .slice(0, 4)
              .map((u) => `${u.packageName} (${u.fromVersion}->${u.toVersion})`)
              .join(", ") || "sync lockfile overrides";
          const commitRes = runCmd(
            "git",
            [
              "commit",
              "-m",
              `fix(security): upgrade ${upgradedPackages.length} packages (${summaryMsg})`,
            ],
            targetDir
          );
          if (commitRes.status === 0) {
            const pushRes = runCmd("git", ["push", "origin", "main"], targetDir);
            if (pushRes.status === 0) {
              commitSha = (runCmd("git", ["rev-parse", "HEAD"], targetDir).stdout || "").trim();
              commitUrl = `https://github.com/${slug}/commit/${commitSha}`;
              log(`[${proj.name}] Pushed main commit: ${commitSha.slice(0, 7)}`);
              log(`[${proj.name}] Deploy & canlı sağlık kontrolü bekleniyor...`);
              deployResult = await waitForDeployAndVerifyHealth(proj, commitSha);
              log(
                `[${proj.name}] Deploy durumu: ${deployResult.deployStatus} (${deployResult.deployUrl || "-"}, HTTP ${deployResult.httpStatus ?? "-"})`
              );
            } else {
              log(`[${proj.name}] git push başarısız: ${pushRes.stderr || pushRes.stdout}`);
            }
          }
        } else if ((gitDiff.stdout || "").trim().length > 0 && !GUARDIAN_GITHUB_TOKEN) {
          log(`[${proj.name}] GUARDIAN_GITHUB_TOKEN eksik; push atlandı.`);
          deployResult.deployStatus = "SKIPPED";
        }
      }

      // Post-Deploy Fresh Clone & Full Verification Re-Scan
      let finalScan = initialScan;
      if (commitSha) {
        const verifyDir = path.join(workDir, `${proj.id}-postdeploy`);
        const reClone = runCmd("git", ["clone", "--depth", "1", cloneUrl, verifyDir], workDir);
        if (reClone.status === 0) {
          finalScan = await scanClonedProject(proj, verifyDir);
          log(
            `[Post-Deploy Tarama] ${proj.name}: kalan zafiyet = ${finalScan.vulnerabilities.length}`
          );
        }
      }

      const nowIso = new Date().toISOString();
      state.projects[i] = {
        ...proj,
        manifestRaw: finalScan.manifestRaw,
        lastScanAt: nowIso,
        nextScanAt: computeNextDailyScanIso(proj.dailyScanTime || "20:30"),
        lastDeployAt:
          deployResult.deployStatus === "SUCCESS" ? nowIso : proj.lastDeployAt,
        status: finalScan.vulnerabilities.length > 0 ? "VULNERABLE" : "HEALTHY",
        packages: compactPackagesForState(finalScan.allPackages),
        vulnerabilities: finalScan.vulnerabilities,
      };
      postScanProjects.push(state.projects[i]);

      for (const up of upgradedPackages) {
        const rec = {
          id: `nightly-rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          projectId: proj.id,
          projectName: proj.name,
          timestamp: nowIso,
          packageName: up.packageName,
          fromVersion: up.fromVersion,
          toSafeVersion: up.toVersion,
          upgradeRisk: classifyUpgradeRisk(up.fromVersion, up.toVersion).risk,
          cveIds: Array.from(
            new Set(
              pre.vulnerabilities
                .filter((v) => v.packageName === up.packageName)
                .map((v) => v.cveId || v.id)
            )
          ),
          verifyStatus: "PASSED",
          deployStatus:
            deployResult.deployStatus === "SUCCESS"
              ? "AUTO_MERGED_DEPLOYED"
              : "DEPLOYED",
          deployTarget: proj.deployTarget,
          commitRef: commitSha ? commitSha.slice(0, 7) : "batch",
          prUrl: commitUrl,
          autoMergedToMain: Boolean(commitSha),
          logs: [
            `[NightlyFullTreeScan] ${up.packageName} (${up.fromVersion} -> ${up.toVersion})`,
            `[BuildAndVerify] ${proj.verifyCommand} + production build -> PASSED`,
            commitUrl ? `[GitPush] ${commitUrl}` : `[DryRun/NoPush]`,
          ],
        };
        state.remediationHistory.unshift(rec);
        newRemediations.push(rec);
      }

      postDeployResults.push({
        projectId: proj.id,
        projectName: proj.name,
        repoUrl: proj.repoUrl,
        beforeVulns,
        afterVulns: finalScan.vulnerabilities.length,
        upgradedPackages,
        blockedPackages,
        remainingVulnsList: finalScan.vulnerabilities.slice(0, 20),
        commitSha: commitSha?.slice(0, 7),
        commitUrl,
        deployStatus: deployResult.deployStatus,
        deployUrl: deployResult.deployUrl,
        httpStatus: deployResult.httpStatus,
      });
    }

    const totalAfterVulns = postDeployResults.reduce(
      (acc, p) => acc + p.afterVulns,
      0
    );
    const totalUpgradedPackages = postDeployResults.reduce(
      (acc, p) => acc + p.upgradedPackages.length,
      0
    );

    const completedIso = new Date().toISOString();
    state.lastGlobalScanAt = completedIso;
    const historyEntry = {
      id: `scan-run-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: completedIso,
      dateKey: toIstanbulDateKey(completedIso),
      trigger: "SCHEDULED_CRON",
      triggerLabel:
        "Her Akşam 20:30 Otonom Tam Ağaç Tarama, Build & Deploy (GitHub Actions)",
      outcome:
        totalAfterVulns > 0
          ? "ISSUES_REMAINING"
          : totalUpgradedPackages > 0
            ? "ISSUES_FOUND_AND_FIXED"
            : "CLEAN_NO_ISSUES",
      verdictTitle:
        totalAfterVulns > 0
          ? `${totalAfterVulns} Zafiyet Kaldı (${totalUpgradedPackages} Paket Güncellendi)`
          : `${totalInitialVulns} Zafiyet Bulundu · ${totalUpgradedPackages} Paket Güncellendi (0 Açık Sorun)`,
      dailyNote: `${preScanProjects.length} repoda tam ağaç taraması (${totalInitialVulns} bulgu) -> ${totalUpgradedPackages} paket güncellendi ve build/deploy doğrulandı; kalan zafiyet: ${totalAfterVulns}.`,
      notes: postDeployResults.map(
        (p) =>
          `${p.projectName}: ${p.beforeVulns} -> ${p.afterVulns} zafiyet (Yükseltilen: ${p.upgradedPackages.length}, Deploy: ${p.deployStatus})`
      ),
      scannedProjectsCount: postScanProjects.length,
      totalPackagesScanned: postScanProjects.reduce((a, p) => a + p.packages.length, 0),
      detectedVulnCount: totalInitialVulns,
      detectedPackageCount: emailFindings.length,
      fixedPackageCount: totalUpgradedPackages,
      remainingVulnCount: totalAfterVulns,
      projectSummaries: postDeployResults.map((p) => ({
        projectId: p.projectId,
        projectName: p.projectName,
        ecosystem:
          state.projects.find((x) => x.id === p.projectId)?.ecosystem || "npm",
        totalPackages:
          state.projects.find((x) => x.id === p.projectId)?.packages.length || 0,
        detectedVulnCount: p.beforeVulns,
        fixedPackageCount: p.upgradedPackages.length,
        remainingVulnCount: p.afterVulns,
        status:
          p.afterVulns > 0
            ? "VULNERABLE"
            : p.upgradedPackages.length > 0
              ? "FIXED"
              : "CLEAN",
      })),
      findings: emailFindings.map((f) => ({
        projectId:
          state.projects.find((x) => x.name === f.projectName)?.id || f.projectName,
        projectName: f.projectName,
        packageName: f.packageName,
        installedVersion: f.installedVersion,
        recommendedSafeVersion: f.recommendedSafeVersion,
        cveIds: f.cveIds,
        severity: f.severity,
        fixedInThisRun: postDeployResults.some(
          (pr) =>
            pr.projectName === f.projectName &&
            pr.upgradedPackages.some((u) => u.packageName === f.packageName)
        ),
      })),
      fixes: newRemediations.map((r) => ({
        projectId: r.projectId,
        projectName: r.projectName,
        packageName: r.packageName,
        fromVersion: r.fromVersion,
        toSafeVersion: r.toSafeVersion,
        cveIds: r.cveIds,
        commitRef: r.commitRef,
        commitUrl: r.prUrl,
        deployStatus: r.deployStatus,
      })),
    };
    state.scanHistory = [historyEntry, ...(state.scanHistory || [])].slice(0, 90);
    state.remediationHistory = (state.remediationHistory || []).slice(0, 200);

    if (!DRY_RUN) {
      fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", "utf8");
      if (process.env.GITHUB_ACTIONS === "true") {
        runCmd("git", ["config", "user.name", "VulnGuardian Bot"], REPO_ROOT);
        runCmd(
          "git",
          ["config", "user.email", "vuln-guardian@users.noreply.github.com"],
          REPO_ROOT
        );
        runCmd("git", ["add", "src/data/guardian-state.json"], REPO_ROOT);
        const stDiff = runCmd(
          "git",
          ["status", "--porcelain", "src/data/guardian-state.json"],
          REPO_ROOT
        );
        if ((stDiff.stdout || "").trim()) {
          runCmd(
            "git",
            [
              "commit",
              "-m",
              "chore(state): nightly full-tree scan & remediation sync [skip ci]",
            ],
            REPO_ROOT
          );
          runCmd("git", ["push", "origin", "main"], REPO_ROOT);
        }
      }
    }

    // === STAGE 5: Email #2 (Post-Deploy Confirmation & Final Verification) ===
    const allClean =
      totalAfterVulns === 0 &&
      postDeployResults.every((p) => p.deployStatus !== "FAILED");
    const allRemainingLackUpstreamVersion =
      totalAfterVulns > 0 &&
      postDeployResults.every((p) =>
        (p.remainingVulnsList || []).every((rv) => !rv.fixedVersion)
      );
    const postSubject = allClean
      ? `[VulnGuardian] ✅ Tüm Sistemler Güncellendi, Deploy Edildi ve Güvenli (0 Zafiyet)`
      : allRemainingLackUpstreamVersion &&
          postDeployResults.every((p) => p.deployStatus !== "FAILED")
        ? `[VulnGuardian] ℹ️ Yama & Deploy Tamamlandı — Kalan ${totalAfterVulns} Zafiyet İçin Paketin Yeni Sürümü Yayınlanmadı`
        : `[VulnGuardian] ⚠️ Yama & Deploy Tamamlandı — ${totalAfterVulns} Zafiyet Kaldı`;
    const postText = [
      `VulnGuardian Deploy Sonrası Doğrulama (${formatIstanbulDateTime(completedIso)} TSİ)`,
      `Önce: ${totalInitialVulns} | Yükseltilen: ${totalUpgradedPackages} | Kalan: ${totalAfterVulns}`,
      ...postDeployResults.flatMap((p) => {
        const lines = [
          `[${p.projectName}] ${p.beforeVulns} -> ${p.afterVulns} | Deploy: ${p.deployStatus}${p.httpStatus ? ` (HTTP ${p.httpStatus})` : ""}${p.commitSha ? ` (${p.commitSha})` : ""}`,
        ];
        const noNew = (p.remainingVulnsList || []).filter(
          (rv) => !rv.fixedVersion
        );
        if (noNew.length > 0) {
          lines.push(
            `  - Paketin yeni sürümü yayınlanmadığı için güncellenemeyenler (başka pakete geçiş yapılmadı): ${noNew.map((rv) => `${rv.packageName}@${rv.installedVersion} (${rv.id})`).join(", ")}`
          );
        }
        return lines;
      }),
    ].join("\n");

    await sendGmail(
      postSubject,
      buildPostDeployHtml(
        postDeployResults,
        completedIso,
        totalInitialVulns,
        totalAfterVulns,
        totalUpgradedPackages
      ),
      postText
    );

    log(
      `ÖZET -> Bulunan: ${totalInitialVulns} | Yükseltilen: ${totalUpgradedPackages} | Kalan: ${totalAfterVulns}`
    );
    if (DRY_RUN) {
      for (const f of emailFindings) {
        log(
          `  [DRY-RUN] ${f.projectName} | ${f.packageName}@${f.installedVersion} (${f.isDirect ? "direct" : f.dependencyPath || "lockfile"}) -> ${f.recommendedSafeVersion || "PARENT_UPGRADE"} [${f.severity}]`
        );
      }
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("[nightly-guardian] FATAL:", err);
  process.exit(1);
});
