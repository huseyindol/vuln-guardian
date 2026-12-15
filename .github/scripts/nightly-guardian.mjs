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
  const match = trimmed.match(/^([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)/);
  return match ? match[1] : trimmed.split(/\s+/)[0];
}

function parseSemverParts(v) {
  const cleaned = cleanVersionString(v);
  const [core] = cleaned.split("-");
  const parts = core.split(".");
  return {
    major: Number(parts[0]) || 0,
    minor: Number(parts[1]) || 0,
    patch: Number(parts[2]) || 0,
    isPrerelease: cleaned.includes("-"),
  };
}

function compareSemver(a, b) {
  const ca = cleanVersionString(a);
  const cb = cleanVersionString(b);
  const [coreA, preA] = ca.split("-");
  const [coreB, preB] = cb.split("-");
  const pa = coreA.split(".").map((x) => Number(x) || 0);
  const pb = coreB.split(".").map((x) => Number(x) || 0);
  for (let i = 0; i < 3; i++) {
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
  const m = c.match(/^(>=|<=|>|<|=)?\s*([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$/);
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
  const branches = rangeExpr.split("||").map((b) => b.trim()).filter(Boolean);
  for (const branch of branches) {
    const clauses = branch.split(/\s+/).filter(Boolean);
    if (clauses.length > 0 && clauses.every((cl) => satisfiesSingleClause(version, cl))) {
      return true;
    }
  }
  return false;
}

function classifyUpgradeRisk(installedVersion, fixedVersion) {
  if (!fixedVersion) {
    return {
      risk: "MANUAL_ONLY",
      reason: "Henüz upstream güvenli (fixed) sürüm yayınlanmadı; manuel inceleme gerekir.",
    };
  }
  const cur = parseSemverParts(installedVersion);
  const target = parseSemverParts(fixedVersion);
  if (target.major > cur.major) {
    return {
      risk: "BREAKING_MAJOR",
      reason: `MAJOR SÜRÜM GEÇİŞİ (v${cur.major} -> v${target.major}): Breaking Change kontrolünden geçirilir.`,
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
    maxBuffer: 25 * 1024 * 1024,
  });
}

function runShell(command, cwd) {
  return spawnSync("bash", ["-lc", command], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, CI: "true", NODE_ENV: "test" },
    maxBuffer: 25 * 1024 * 1024,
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
  } else if (ecosystem === "Maven") {
    const parentMatch = content.match(
      /<parent>[\s\S]*?<groupId>([\s\S]*?)<\/groupId>[\s\S]*?<artifactId>([\s\S]*?)<\/artifactId>[\s\S]*?<version>([\s\S]*?)<\/version>[\s\S]*?<\/parent>/
    );
    const parentVersion = parentMatch ? parentMatch[3].trim() : "3.5.0";
    if (parentMatch) {
      packages.push({
        name: `${parentMatch[1].trim()}:${parentMatch[2].trim()}`,
        rawSpec: parentVersion,
        cleanVersion: cleanVersionString(parentVersion),
        section: "maven",
        ecosystem: "Maven",
        status: "SAFE",
        vulnerabilityCount: 0,
        recommendedSafeVersion: null,
      });
    }
    const SPRING_BOOT_35_BOM = {
      "org.postgresql:postgresql": "42.7.5",
      "org.projectlombok:lombok": "1.18.38",
      "io.micrometer:micrometer-registry-prometheus": "1.15.4",
      "io.micrometer:micrometer-tracing-bridge-brave": "1.5.4",
      "io.zipkin.reporter2:zipkin-reporter-brave": "3.5.1",
      "com.fasterxml.jackson.datatype:jackson-datatype-hibernate6": "2.19.2",
    };
    const depsBlock = content.match(/<dependencies>([\s\S]*?)<\/dependencies>/);
    const depSource = depsBlock ? depsBlock[1] : content;
    const depRegex = /<dependency>([\s\S]*?)<\/dependency>/g;
    let match;
    while ((match = depRegex.exec(depSource)) !== null) {
      const block = match[1];
      const g = block.match(/<groupId>([\s\S]*?)<\/groupId>/)?.[1]?.trim();
      const a = block.match(/<artifactId>([\s\S]*?)<\/artifactId>/)?.[1]?.trim();
      let v = block.match(/<version>([\s\S]*?)<\/version>/)?.[1]?.trim();
      if (!g || !a) continue;
      const coord = `${g}:${a}`;
      if (!v || v.startsWith("${")) {
        if (g.startsWith("org.springframework.boot")) v = parentVersion;
        else if (SPRING_BOOT_35_BOM[coord]) v = SPRING_BOOT_35_BOM[coord];
        else v = parentVersion;
      }
      packages.push({
        name: coord,
        rawSpec: v,
        cleanVersion: cleanVersionString(v),
        section: "maven",
        ecosystem: "Maven",
        status: "SAFE",
        vulnerabilityCount: 0,
        recommendedSafeVersion: null,
      });
    }
  } else if (ecosystem === "Pub") {
    const lines = content.split(/\r?\n/);
    let currentSection = null;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (/^dependencies:\s*$/.test(trimmed) || /^dev_dependencies:\s*$/.test(trimmed)) {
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
      const cleanVersion = cleanVersionString(verMatch[1]);
      if (cleanVersion && /^[0-9]/.test(cleanVersion)) {
        const key = `${currentPkg}@${cleanVersion}`;
        if (!seen.has(key)) {
          seen.add(key);
          packages.push({
            name: currentPkg,
            rawSpec: verMatch[1],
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

function mergePackages(manifestPkgs, lockfilePkgs) {
  const merged = [...manifestPkgs];
  const seen = new Set(manifestPkgs.map((p) => `${p.name}@${p.cleanVersion}`));
  for (const lp of lockfilePkgs) {
    const key = `${lp.name}@${lp.cleanVersion}`;
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(lp);
    }
  }
  return merged;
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
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") return { severity: "MEDIUM", score: 5.8 };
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

function runBunAuditJson(repoDir) {
  const res = runCmd("bun", ["audit", "--json"], repoDir);
  const rawOut = `${res.stdout || ""}\n${res.stderr || ""}`;
  const jsonStart = rawOut.indexOf("{");
  if (jsonStart === -1) return {};
  const jsonEnd = rawOut.lastIndexOf("}");
  if (jsonEnd <= jsonStart) return {};
  try {
    return JSON.parse(rawOut.slice(jsonStart, jsonEnd + 1));
  } catch {
    return {};
  }
}

const npmMetaCache = new Map();
async function fetchNpmPublishedVersions(pkgName) {
  if (npmMetaCache.has(pkgName)) return npmMetaCache.get(pkgName);
  try {
    const resp = await fetch(
      `https://registry.npmjs.org/${encodeURIComponent(pkgName)}`,
      { headers: { Accept: "application/vnd.npm.install-v1+json" } }
    );
    if (!resp.ok) {
      npmMetaCache.set(pkgName, []);
      return [];
    }
    const data = await resp.json();
    const versions = Object.keys(data.versions || {}).sort(compareSemver);
    npmMetaCache.set(pkgName, versions);
    return versions;
  } catch {
    npmMetaCache.set(pkgName, []);
    return [];
  }
}

async function resolvePublishedSafeNpmVersion(
  pkgName,
  installedVersion,
  vulnerableRangeStrings,
  osvFixedCandidates
) {
  const published = await fetchNpmPublishedVersions(pkgName);
  const allowPre = installedVersion.includes("-");
  const stableVersions = published.filter(
    (v) => (allowPre || !v.includes("-")) && compareSemver(v, installedVersion) > 0
  );

  if (stableVersions.length === 0) return null;

  const isVersionSafe = (v) => {
    for (const vr of vulnerableRangeStrings) {
      if (vr && satisfiesSemverRange(v, vr)) return false;
    }
    if (osvFixedCandidates.length > 0) {
      // Must be >= highest OSV fixed candidate within the same major if one exists, or >= smallest fixed if major bump
      const sameMajFixes = osvFixedCandidates.filter(
        (f) => parseSemverParts(f).major === parseSemverParts(v).major
      );
      if (sameMajFixes.length > 0) {
        const highestSameMajFix = sameMajFixes[sameMajFixes.length - 1];
        if (compareSemver(v, highestSameMajFix) < 0) return false;
      } else {
        const minFix = osvFixedCandidates[0];
        if (compareSemver(v, minFix) < 0) return false;
      }
    }
    return true;
  };

  const safeCandidates = stableVersions.filter(isVersionSafe);
  if (safeCandidates.length === 0) return null;

  const curMaj = parseSemverParts(installedVersion).major;
  const sameMajorSafe = safeCandidates.find(
    (v) => parseSemverParts(v).major === curMaj
  );
  return sameMajorSafe || safeCandidates[0];
}

async function scanClonedProject(project, repoDir) {
  const manifestPath = path.join(repoDir, project.manifestFile);
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Manifest bulunamadı: ${project.manifestFile} (${project.name})`);
  }
  const manifestRaw = fs.readFileSync(manifestPath, "utf8");
  const manifestPkgs = parseManifestPackages(project.ecosystem, manifestRaw);

  let lockPkgs = [];
  let bunAuditMap = {};

  if (project.ecosystem === "npm") {
    const bunLockPath = path.join(repoDir, "bun.lock");
    if (fs.existsSync(bunLockPath)) {
      lockPkgs = parseBunLockPackages(fs.readFileSync(bunLockPath, "utf8"));
      bunAuditMap = runBunAuditJson(repoDir);
    }
  } else if (project.ecosystem === "Pub") {
    const pubLockPath = path.join(repoDir, "pubspec.lock");
    if (fs.existsSync(pubLockPath)) {
      lockPkgs = parsePubspecLockPackages(fs.readFileSync(pubLockPath, "utf8"));
    }
  }

  const allPackages = mergePackages(manifestPkgs, lockPkgs);
  const osvByIdx = await queryOsvBatch(allPackages);

  const vulns = [];
  const vulnRangesByPkg = new Map();
  const osvFixesByPkg = new Map();

  // Collect OSV advisories per package instance
  for (const [idx, osvDetails] of osvByIdx.entries()) {
    const pkg = allPackages[idx];
    for (const detail of osvDetails) {
      const ghsaId =
        detail.id?.startsWith("GHSA-")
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

  // Merge `bun audit --json` advisories (catches nested/transitive advisories accurately)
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
      if (affectedInstances.length === 0) {
        affectedInstances = [matchingPkgs[0]];
      }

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

  // Group vulnerabilities by pkgRef (unique name + installedVersion + section) and resolve real published safe versions
  const vulnPkgs = new Set(vulns.map((v) => v.pkgRef));
  for (const pkg of vulnPkgs) {
    const pkgVulns = vulns.filter((v) => v.pkgRef === pkg);
    pkg.status = "VULNERABLE";
    pkg.vulnerabilityCount = pkgVulns.length;

    let safeVer = null;
    if (pkg.ecosystem === "npm") {
      const ranges = vulnRangesByPkg.get(pkg.name) || [];
      const osvFixes = (osvFixesByPkg.get(pkg.name) || []).sort(compareSemver);
      safeVer = await resolvePublishedSafeNpmVersion(
        pkg.name,
        pkg.cleanVersion,
        ranges,
        osvFixes
      );
    } else {
      const fixes = pkgVulns
        .map((v) => v.fixedVersion)
        .filter(Boolean)
        .sort(compareSemver);
      const sameMaj = fixes.filter(
        (f) => parseSemverParts(f).major === parseSemverParts(pkg.cleanVersion).major
      );
      safeVer = sameMaj[sameMaj.length - 1] || fixes[0] || null;
    }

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
    (a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0) || b.cvssScore - a.cvssScore
  );

  return {
    manifestRaw,
    allPackages,
    vulnerabilities: vulns,
  };
}

function applyNpmPatchesToManifest(manifestRaw, targets) {
  const json = JSON.parse(manifestRaw);
  json.overrides = json.overrides || {};

  for (const t of targets) {
    const { name, safeVersion } = t;
    let updatedDirect = false;
    let effectiveSafe = safeVersion;

    for (const sec of ["dependencies", "devDependencies"]) {
      if (json[sec] && typeof json[sec][name] === "string") {
        const oldVal = json[sec][name];
        const prefix = oldVal.startsWith("^") ? "^" : oldVal.startsWith("~") ? "~" : "";
        const oldClean = cleanVersionString(oldVal);
        if (compareSemver(oldClean, safeVersion) < 0) {
          json[sec][name] = `${prefix}${safeVersion}`;
        } else if (compareSemver(oldClean, effectiveSafe) > 0) {
          effectiveSafe = oldClean;
        }
        updatedDirect = true;
      }
    }

    // Always pin override if transitive/nested or already in overrides so bun collapses nested vulnerable copies
    if (t.needsOverride || !updatedDirect || (json.overrides && json.overrides[name])) {
      json.overrides[name] = `^${effectiveSafe}`;
    }

    // Lockstep peer family sync (e.g. vitest <-> @vitest/ui, react <-> react-dom)
    const family = NPM_LOCKSTEP_FAMILIES.find((fam) => fam.includes(name));
    if (family) {
      const targetMaj = parseSemverParts(safeVersion).major;
      for (const sibling of family) {
        if (sibling === name) continue;
        for (const sec of ["dependencies", "devDependencies"]) {
          if (json[sec] && typeof json[sec][sibling] === "string") {
            const sibRaw = json[sec][sibling];
            const sibClean = cleanVersionString(sibRaw);
            if (
              parseSemverParts(sibClean).major === targetMaj &&
              compareSemver(sibClean, safeVersion) < 0
            ) {
              const prefix = sibRaw.startsWith("^") ? "^" : sibRaw.startsWith("~") ? "~" : "";
              json[sec][sibling] = `${prefix}${safeVersion}`;
            }
          }
        }
      }
    }
  }

  return JSON.stringify(json, null, 2) + "\n";
}

function verifyNpmRepo(repoDir, verifyCommand) {
  let installOk = false;
  let lastOut = "";
  for (let attempt = 1; attempt <= 2; attempt++) {
    const inst = runCmd("bun", ["install"], repoDir);
    if (inst.status === 0) {
      installOk = true;
      break;
    }
    lastOut = `${inst.stdout || ""}\n${inst.stderr || ""}`.slice(-1000);
  }
  if (!installOk) {
    return { ok: false, reason: `bun install başarısız: ${lastOut}` };
  }

  const frozen = runCmd("bun", ["install", "--frozen-lockfile"], repoDir);
  if (frozen.status !== 0) {
    return {
      ok: false,
      reason: `bun install --frozen-lockfile başarısız: ${(frozen.stderr || frozen.stdout || "").slice(-600)}`,
    };
  }

  if (verifyCommand && verifyCommand.includes("format:check")) {
    runCmd("bunx", ["prettier", "--write", "package.json"], repoDir);
  }

  if (verifyCommand) {
    const check = runShell(verifyCommand, repoDir);
    if (check.status !== 0) {
      const errTail = `${check.stdout || ""}\n${check.stderr || ""}`.slice(-1000);
      return { ok: false, reason: `Doğrulama komutu (${verifyCommand}) başarısız: ${errTail}` };
    }
  }

  return { ok: true, reason: "OK" };
}

async function waitForVercelProductionDeploy(repoUrl, commitSha) {
  const slug = extractGithubRepoSlug(repoUrl);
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

  const maxAttempts = 24; // up to 6 minutes
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    await new Promise((r) => setTimeout(r, 15_000));
    try {
      const depResp = await fetch(
        `https://api.github.com/repos/${slug}/deployments?sha=${encodeURIComponent(commitSha)}&per_page=10`,
        { headers }
      );
      if (!depResp.ok) continue;
      const deployments = await depResp.json();
      if (!Array.isArray(deployments) || deployments.length === 0) {
        if (attempt >= 4) {
          return { deployStatus: "NOT_REQUIRED", deployUrl: undefined, httpStatus: null };
        }
        continue;
      }

      const prodDep =
        deployments.find((d) => String(d.environment || "").toLowerCase() === "production") ||
        deployments[0];

      const stResp = await fetch(prodDep.statuses_url, { headers });
      if (!stResp.ok) continue;
      const statuses = await stResp.json();
      const latest = Array.isArray(statuses) ? statuses[0] : null;
      if (!latest) continue;

      if (latest.state === "success") {
        const deployUrl = latest.environment_url || latest.target_url || undefined;
        let httpStatus = null;
        if (deployUrl && deployUrl.startsWith("https://")) {
          try {
            const siteResp = await fetch(deployUrl, { method: "GET" });
            httpStatus = siteResp.status;
          } catch {
            httpStatus = null;
          }
        }
        return {
          deployStatus: httpStatus && httpStatus >= 500 ? "FAILED" : "SUCCESS",
          deployUrl,
          httpStatus,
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
      // Retry on transient API error
    }
  }

  return { deployStatus: "FAILED", deployUrl: undefined, httpStatus: null };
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

function buildPreAlertHtml(findings, scannedAtIso, totalProjects, vulnProjectsCount, sevCounts) {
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
        ? "Doğrudan (package.json)"
        : f.dependencyPath
          ? `Alt Bağımlılık (${f.dependencyPath})`
          : "Alt Bağımlılık (bun.lock)";
      const targetText = f.recommendedSafeVersion
        ? `<code>${escapeHtml(f.recommendedSafeVersion)}</code>`
        : `<span style="color:#b45309;">Manuel İnceleme (Upstream yama yok)</span>`;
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

  return `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
    <div style="background:#111827;color:#ffffff;padding:20px 24px;">
      <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:#f87171;font-weight:700;">VulnGuardian — Ön Uyarı Raporu (Aşama 1/2)</div>
      <h1 style="margin:6px 0 0;font-size:20px;">${findings.length} Güvenlik Zafiyeti Tespit Edildi</h1>
      <p style="margin:6px 0 0;font-size:13px;color:#d1d5db;">Tarama Zamanı: ${escapeHtml(formatIstanbulDateTime(scannedAtIso))} (TSİ) · ${vulnProjectsCount}/${totalProjects} projede bulgu</p>
    </div>
    <div style="padding:20px 24px;">
      <p style="font-size:13px;margin:0 0 14px;"><strong>CRITICAL:</strong> ${sevCounts.CRITICAL} &nbsp;|&nbsp; <strong>HIGH:</strong> ${sevCounts.HIGH} &nbsp;|&nbsp; <strong>MEDIUM:</strong> ${sevCounts.MEDIUM} &nbsp;|&nbsp; <strong>LOW:</strong> ${sevCounts.LOW}</p>
      <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">Günlük <code>bun.lock</code> ve manifest taramasında aşağıdaki zafiyetler tespit edildi. Güvenli sürümlere yükseltme, test doğrulama, repo güncelleme ve deploy süreci başlatıldı; işlem tamamlandıktan sonra doğrulama raporu ayrıca mail atılacaktır.</p>
      <table style="width:100%;border-collapse:collapse;font-size:13px;text-align:left;">
        <thead><tr style="background:#f9fafb;border-bottom:2px solid #e5e7eb;"><th style="padding:10px;">Proje</th><th style="padding:10px;">Paket / Yol</th><th style="padding:10px;">Mevcut</th><th style="padding:10px;">Hedef Safe</th><th style="padding:10px;">Önem</th><th style="padding:10px;">CVE / GHSA & Özet</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <div style="margin-top:20px;text-align:right;"><a href="${DASHBOARD_URL}" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Komut Merkezini Aç →</a></div>
    </div>
  </div>`;
}

function buildPostDeployHtml(projectResults, completedAtIso, totalBefore, totalAfter, totalUpgraded) {
  const allClean =
    totalAfter === 0 && projectResults.every((p) => p.deployStatus !== "FAILED");
  const headerBg = allClean ? "#065f46" : "#92400e";
  const headerAccent = allClean ? "#a7f3d0" : "#fde68a";
  const headerTitle = allClean
    ? "Tüm Güncellemeler Deploy Edildi — Sistem Güvenli (0 Zafiyet)"
    : `Yama & Deploy Tamamlandı — ${totalAfter} Açık Zafiyet Kaldı`;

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
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fef2f2;border-left:3px solid #dc2626;font-size:12px;"><strong>Test/Derleme Hatası Nedeniyle Engellenenler:</strong><ul>${p.blockedPackages
              .map(
                (b) =>
                  `<li><code>${escapeHtml(b.packageName)}</code> (${escapeHtml(b.fromVersion)} → ${escapeHtml(b.toVersion)}): ${escapeHtml(b.reason.slice(0, 220))}</li>`
              )
              .join("")}</ul></div>`
          : "";
      const manual =
        p.manualOnlyPackages.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fffbeb;border-left:3px solid #d97706;font-size:12px;"><strong>Upstream Yama Yayınlanmayan Paketler (Manuel İnceleme):</strong><ul>${p.manualOnlyPackages
              .map(
                (m) =>
                  `<li><code>${escapeHtml(m.packageName)}@${escapeHtml(m.installedVersion)}</code> (${m.cveIds.slice(0, 3).map(escapeHtml).join(", ")})</li>`
              )
              .join("")}</ul></div>`
          : "";
      const deployBadge =
        p.deployStatus === "SUCCESS"
          ? `<span style="color:#065f46;font-weight:700;">✅ Production Deploy Başarılı${p.httpStatus ? ` (HTTP ${p.httpStatus})` : ""}</span>`
          : p.deployStatus === "FAILED"
            ? `<span style="color:#dc2626;font-weight:700;">❌ Deploy Başarısız</span>`
            : `<span style="color:#4b5563;">${escapeHtml(p.deployStatus)}</span>`;

      return `<div style="border:1px solid #e5e7eb;border-radius:8px;padding:14px 16px;margin-bottom:14px;">
        <div style="margin-bottom:8px;"><strong>${escapeHtml(p.projectName)}</strong> &nbsp; <span style="font-size:12px;font-weight:700;padding:2px 8px;border-radius:999px;background:${p.afterVulns === 0 ? "#d1fae5;color:#065f46" : "#fef3c7;color:#92400e"};">Önce: ${p.beforeVulns} → Sonra: ${p.afterVulns}</span></div>
        <div style="font-size:13px;margin-bottom:6px;"><strong>Deploy:</strong> ${deployBadge}${p.deployUrl ? ` · <a href="${escapeHtml(p.deployUrl)}" style="color:#2563eb;">Canlı URL</a>` : ""}${p.commitUrl ? ` · <a href="${escapeHtml(p.commitUrl)}" style="color:#2563eb;">Commit (${escapeHtml(p.commitSha || "main")})</a>` : ""}</div>
        <div style="font-size:13px;"><strong>Yükseltilen Paketler (${p.upgradedPackages.length}):</strong><ul style="margin:4px 0 0 18px;padding:0;">${upgraded}</ul></div>
        ${blocked}
        ${manual}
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
      <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">Güncellenen repolar tekrar klonlanıp <code>bun.lock</code> ve manifest dosyaları yeniden tarandı. Önce: <strong>${totalBefore}</strong> zafiyet → Yükseltilen: <strong>${totalUpgraded}</strong> paket → Kalan: <strong>${totalAfter}</strong> zafiyet.</p>
      ${cards}
      <div style="margin-top:18px;text-align:right;"><a href="${DASHBOARD_URL}/history" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Tarama Geçmişini Gör →</a></div>
    </div>
  </div>`;
}

async function main() {
  const state = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "vuln-guardian-nightly-"));
  log(`Çalışma dizini: ${workDir} (DRY_RUN=${DRY_RUN})`);

  try {
    const preScanProjects = [];
    const postScanProjects = [];
    const emailFindings = [];
    const postDeployResults = [];
    const newRemediations = [];
    const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

    const clonedDirs = new Map();

    // === STAGE 1: Clone & Deep Scan (manifest + bun.lock/pubspec.lock) ===
    for (const proj of state.projects) {
      const slug = extractGithubRepoSlug(proj.repoUrl);
      if (!slug) {
        log(`[ATLANDI] ${proj.id} için repoUrl yok.`);
        continue;
      }
      const cloneUrl = GUARDIAN_GITHUB_TOKEN
        ? `https://x-access-token:${GUARDIAN_GITHUB_TOKEN}@github.com/${slug}.git`
        : `https://github.com/${slug}.git`;
      const targetDir = path.join(workDir, proj.id);
      log(`Klonlanıyor: ${slug} -> ${targetDir}`);
      const cloneRes = runCmd("git", ["clone", "--depth", "1", cloneUrl, targetDir], workDir);
      if (cloneRes.status !== 0) {
        throw new Error(`git clone başarısız (${slug}): ${cloneRes.stderr || cloneRes.stdout}`);
      }
      clonedDirs.set(proj.id, { targetDir, slug, cloneUrl });

      const scanRes = await scanClonedProject(proj, targetDir);
      log(
        `[Ön Tarama] ${proj.name}: ${scanRes.allPackages.length} paket (manifest + lockfile) -> ${scanRes.vulnerabilities.length} zafiyet`
      );

      preScanProjects.push({
        ...proj,
        manifestRaw: scanRes.manifestRaw,
        packages: compactPackagesForState(scanRes.allPackages.map((p) => ({ ...p }))),
        vulnerabilities: [...scanRes.vulnerabilities],
      });

      for (const v of scanRes.vulnerabilities) {
        sevCounts[v.severity] = (sevCounts[v.severity] || 0) + 1;
      }

      // Build per-package summary rows for Email #1
      const vulnPkgs = scanRes.allPackages.filter((p) => p.status === "VULNERABLE");
      for (const pkg of vulnPkgs) {
        const pkgVulns = scanRes.vulnerabilities.filter(
          (v) => v.packageName === pkg.name && v.installedVersion === pkg.cleanVersion
        );
        const top = pkgVulns[0];
        if (!top) continue;
        emailFindings.push({
          projectName: proj.name,
          packageName: pkg.name,
          dependencyPath: pkg.dependencyPath,
          isDirect: pkg.section !== "overrides" && pkg.section !== "lockfile",
          installedVersion: pkg.cleanVersion,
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

    // If 0 vulnerabilities across all projects -> update state cleanly, send NO email, exit 0.
    if (totalInitialVulns === 0) {
      log("Tüm projeler temiz (0 zafiyet). Mail gönderilmiyor.");
      const nowIso = new Date().toISOString();
      for (let i = 0; i < state.projects.length; i++) {
        const pre = preScanProjects.find((x) => x.id === state.projects[i].id);
        if (!pre) continue;
        state.projects[i] = {
          ...state.projects[i],
          manifestRaw: pre.manifestRaw,
          lastScanAt: nowIso,
          nextScanAt: computeNextDailyScanIso(state.projects[i].dailyScanTime || "20:30"),
          status: "HEALTHY",
          packages: pre.packages,
          vulnerabilities: [],
        };
      }
      state.lastGlobalScanAt = nowIso;
      if (!DRY_RUN) {
        fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", "utf8");
      }
      return;
    }

    // === STAGE 2: Email #1 (Pre-Remediation Alert) ===
    const impactedNames = Array.from(new Set(emailFindings.map((f) => f.projectName)));
    const preSubject = `[VulnGuardian] ⚠️ ${totalInitialVulns} Zafiyet Tespit Edildi (${impactedNames.join(", ")}) — Otomatik Yama Başlatıldı`;
    const preText = [
      `VulnGuardian Ön Uyarı Raporu (${formatIstanbulDateTime(new Date().toISOString())} TSİ)`,
      `Toplam ${totalInitialVulns} zafiyet (${vulnerableProjectsCount}/${preScanProjects.length} proje)`,
      ...emailFindings.map(
        (f) =>
          `- [${f.severity}] ${f.projectName} | ${f.packageName}@${f.installedVersion} -> ${f.recommendedSafeVersion || "Manuel İnceleme"}`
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

    // === STAGE 3 & 4: Real Remediation + Real Verification + Repo Push + Deploy Wait + Post-Deploy Re-Scan ===
    for (let i = 0; i < state.projects.length; i++) {
      const proj = state.projects[i];
      const pre = preScanProjects.find((x) => x.id === proj.id);
      const repoInfo = clonedDirs.get(proj.id);
      if (!pre || !repoInfo) continue;

      const { targetDir, slug, cloneUrl } = repoInfo;
      const beforeVulns = pre.vulnerabilities.length;
      const upgradedPackages = [];
      const blockedPackages = [];
      const manualOnlyPackages = [];
      let commitSha;
      let commitUrl;
      let deployResult = {
        deployStatus: "NOT_REQUIRED",
        deployUrl: undefined,
        httpStatus: null,
      };

      const vulnPkgs = pre.packages.filter((p) => p.status === "VULNERABLE");
      for (const vp of vulnPkgs) {
        if (!vp.recommendedSafeVersion) {
          const pkgCves = pre.vulnerabilities
            .filter((v) => v.packageName === vp.name && v.installedVersion === vp.cleanVersion)
            .map((v) => v.cveId || v.id);
          manualOnlyPackages.push({
            packageName: vp.name,
            installedVersion: vp.cleanVersion,
            cveIds: Array.from(new Set(pkgCves)),
            reason: vp.upgradeRiskReason || "Henüz upstream güvenli sürüm yayınlanmadı.",
          });
        }
      }

      // Deduplicate patchable targets by package name (pick highest safe version per package name)
      const targetMap = new Map();
      for (const vp of vulnPkgs) {
        if (!vp.recommendedSafeVersion) continue;
        const existing = targetMap.get(vp.name);
        const needsOverride = vp.section === "lockfile" || vp.section === "overrides";
        if (!existing || compareSemver(vp.recommendedSafeVersion, existing.safeVersion) > 0) {
          targetMap.set(vp.name, {
            name: vp.name,
            fromVersion: vp.cleanVersion,
            safeVersion: vp.recommendedSafeVersion,
            needsOverride: needsOverride || Boolean(existing?.needsOverride),
          });
        } else if (needsOverride) {
          existing.needsOverride = true;
        }
      }
      const patchTargets = Array.from(targetMap.values());

      if (!DRY_RUN && proj.autoRemediate && proj.ecosystem === "npm" && patchTargets.length > 0) {
        const pkgJsonPath = path.join(targetDir, "package.json");
        const origManifest = fs.readFileSync(pkgJsonPath, "utf8");

        log(`[${proj.name}] ${patchTargets.length} paket için toplu yama + doğrulama başlıyor...`);
        fs.writeFileSync(
          pkgJsonPath,
          applyNpmPatchesToManifest(origManifest, patchTargets),
          "utf8"
        );
        const batchVerify = verifyNpmRepo(targetDir, proj.verifyCommand);

        if (batchVerify.ok) {
          log(`[${proj.name}] ✅ Toplu yama tüm kontrollerden geçti!`);
          upgradedPackages.push(
            ...patchTargets.map((t) => ({
              packageName: t.name,
              fromVersion: t.fromVersion,
              toVersion: t.safeVersion,
              viaOverride: t.needsOverride,
            }))
          );
        } else {
          log(`[${proj.name}] ⚠️ Toplu doğrulama başarısız; paket bazlı izolasyon başlatılıyor...`);
          runCmd("git", ["checkout", "--", "package.json", "bun.lock"], targetDir);
          const accepted = [];

          for (const t of patchTargets) {
            const candidateList = [...accepted, t];
            fs.writeFileSync(
              pkgJsonPath,
              applyNpmPatchesToManifest(origManifest, candidateList),
              "utf8"
            );
            const singleVerify = verifyNpmRepo(targetDir, proj.verifyCommand);
            if (singleVerify.ok) {
              accepted.push(t);
              upgradedPackages.push({
                packageName: t.name,
                fromVersion: t.fromVersion,
                toVersion: t.safeVersion,
                viaOverride: t.needsOverride,
              });
              log(`  ✓ ${t.name} -> ${t.safeVersion} geçti`);
            } else {
              blockedPackages.push({
                packageName: t.name,
                fromVersion: t.fromVersion,
                toVersion: t.safeVersion,
                reason: singleVerify.reason,
              });
              log(`  ✗ ${t.name} -> ${t.safeVersion} ENGELLENDİ`);
              // Re-apply only accepted so far
              runCmd("git", ["checkout", "--", "package.json", "bun.lock"], targetDir);
              if (accepted.length > 0) {
                fs.writeFileSync(
                  pkgJsonPath,
                  applyNpmPatchesToManifest(origManifest, accepted),
                  "utf8"
                );
                runCmd("bun", ["install"], targetDir);
              }
            }
          }
        }

        const gitDiff = runCmd("git", ["status", "--porcelain", "package.json", "bun.lock"], targetDir);
        if ((gitDiff.stdout || "").trim().length > 0 && GUARDIAN_GITHUB_TOKEN) {
          runCmd("git", ["config", "user.name", "VulnGuardian Bot"], targetDir);
          runCmd(
            "git",
            ["config", "user.email", "vuln-guardian@users.noreply.github.com"],
            targetDir
          );
          runCmd("git", ["add", "package.json", "bun.lock"], targetDir);
          const summaryMsg = upgradedPackages
            .slice(0, 4)
            .map((u) => `${u.packageName} (${u.fromVersion}->${u.toVersion})`)
            .join(", ");
          const commitRes = runCmd(
            "git",
            [
              "commit",
              "-m",
              `fix(security): upgrade ${upgradedPackages.length} vulnerable packages (${summaryMsg})`,
            ],
            targetDir
          );
          if (commitRes.status === 0) {
            const pushRes = runCmd("git", ["push", "origin", "main"], targetDir);
            if (pushRes.status === 0) {
              commitSha = (runCmd("git", ["rev-parse", "HEAD"], targetDir).stdout || "").trim();
              commitUrl = `https://github.com/${slug}/commit/${commitSha}`;
              log(`[${proj.name}] Pushed main commit: ${commitSha.slice(0, 7)}`);

              if (proj.deployTarget === "Vercel") {
                log(`[${proj.name}] Vercel Production deploy bekleniyor...`);
                deployResult = await waitForVercelProductionDeploy(proj.repoUrl, commitSha);
                log(
                  `[${proj.name}] Deploy durumu: ${deployResult.deployStatus} (${deployResult.deployUrl || "-"})`
                );
              }
            } else {
              log(`[${proj.name}] git push başarısız: ${pushRes.stderr || pushRes.stdout}`);
            }
          }
        } else if ((gitDiff.stdout || "").trim().length > 0 && !GUARDIAN_GITHUB_TOKEN) {
          log(`[${proj.name}] GUARDIAN_GITHUB_TOKEN olmadığı için push atlandı.`);
          deployResult.deployStatus = "SKIPPED";
        }
      }

      // Post-Deploy Re-Scan (re-clone fresh main if pushed, else reuse pre)
      let finalScan = {
        manifestRaw: pre.manifestRaw,
        allPackages: pre.packages,
        vulnerabilities: pre.vulnerabilities,
      };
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
            `[NightlyLockfileScan] ${up.packageName} (${up.fromVersion} -> ${up.toVersion})`,
            `[VerifyCommand] ${proj.verifyCommand} -> PASSED`,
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
        manualOnlyPackages,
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

    // Update scanHistory & state.json
    const completedIso = new Date().toISOString();
    state.lastGlobalScanAt = completedIso;
    const historyEntry = {
      id: `scan-run-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: completedIso,
      dateKey: toIstanbulDateKey(completedIso),
      trigger: "SCHEDULED_CRON",
      triggerLabel: "Her Akşam 20:30 Otonom Lockfile Tarama & Deploy (GitHub Actions)",
      outcome:
        totalAfterVulns > 0
          ? "ISSUES_REMAINING"
          : totalUpgradedPackages > 0
            ? "ISSUES_FOUND_AND_FIXED"
            : "CLEAN_NO_ISSUES",
      verdictTitle:
        totalAfterVulns > 0
          ? `${totalAfterVulns} Açık Zafiyet Kaldı (${totalUpgradedPackages} Paket Yamalandı)`
          : `${totalInitialVulns} Zafiyet Bulundu · ${totalUpgradedPackages} Paket Güvenli Sürüme Yükseltildi (0 Açık Sorun)`,
      dailyNote: `bun.lock + manifest taramasında ${totalInitialVulns} bulgu tespit edildi, ${totalUpgradedPackages} paket doğrulandı ve deploy edildi; kalan zafiyet: ${totalAfterVulns}.`,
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
        status: p.afterVulns > 0 ? "VULNERABLE" : p.upgradedPackages.length > 0 ? "FIXED" : "CLEAN",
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
        const stDiff = runCmd("git", ["status", "--porcelain", "src/data/guardian-state.json"], REPO_ROOT);
        if ((stDiff.stdout || "").trim()) {
          runCmd(
            "git",
            ["commit", "-m", "chore(state): nightly lockfile scan & remediation sync [skip ci]"],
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
    const postSubject = allClean
      ? `[VulnGuardian] ✅ Repolar Güncellendi, Deploy Edildi ve Güvenli (0 Zafiyet)`
      : `[VulnGuardian] ⚠️ Yama & Deploy Tamamlandı — ${totalAfterVulns} Zafiyet Kaldı`;
    const postText = [
      `VulnGuardian Deploy Sonrası Doğrulama (${formatIstanbulDateTime(completedIso)} TSİ)`,
      `Önce: ${totalInitialVulns} | Yükseltilen: ${totalUpgradedPackages} | Kalan: ${totalAfterVulns}`,
      ...postDeployResults.map(
        (p) =>
          `[${p.projectName}] ${p.beforeVulns} -> ${p.afterVulns} | Deploy: ${p.deployStatus}${p.commitSha ? ` (${p.commitSha})` : ""}`
      ),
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
          `  [DRY-RUN] ${f.projectName} | ${f.packageName}@${f.installedVersion} (${f.isDirect ? "direct" : f.dependencyPath || "lockfile"}) -> ${f.recommendedSafeVersion || "MANUAL_ONLY"} [${f.severity}]`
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
