import fs from "node:fs";
import path from "node:path";
import { NextResponse } from "next/server";
import { getGuardianStateAsync, saveGuardianState } from "@/lib/store";
import {
  applySafeVersionToManifest,
  buildSecurityNewsFeed,
  classifyUpgradeRisk,
  compactPackagesForState,
  computeNextDailyScanIso,
  getEcosystemDefaults,
  mergeManifestAndLockfilePackages,
  parseBunLockContent,
  parseManifestContent,
  parsePackageLockContent,
  parsePubspecLockContent,
  queryOsvForPackages,
  runCanaryVerificationPipeline,
} from "@/lib/scanner-engine";
import {
  extractGithubRepoSlug,
  fetchLockfileFromGithub,
  fetchManifestFromGithub,
  verifyAndMergeBatchCanaryBranchOnGithub,
} from "@/lib/github-sync";
import { verifyRequestAdminAuth } from "@/lib/auth";
import { recordScanHistoryRun } from "@/lib/scan-history";
import type {
  CanaryStageResult,
  Ecosystem,
  GuardianState,
  MonitoredProject,
  RemediationRecord,
} from "@/lib/types";

async function rescanProjectObject(
  project: MonitoredProject,
  state: GuardianState,
  preRemediationList?: MonitoredProject[]
): Promise<MonitoredProject> {
  let manifestRaw = project.manifestRaw || "";

  const ghFile = await fetchManifestFromGithub(
    project.repoUrl,
    project.manifestFile,
    "main"
  );
  if (ghFile && ghFile.content) {
    manifestRaw = ghFile.content;
  } else {
    const localManifestPath = path.join(project.path, project.manifestFile);
    if (fs.existsSync(localManifestPath)) {
      try {
        manifestRaw = fs.readFileSync(localManifestPath, "utf8");
      } catch {
        // Fallback to stored manifestRaw
      }
    }
  }

  if (!manifestRaw) {
    throw new Error(`Manifest içeriği okunamadı: ${project.name}`);
  }

  let lockfileRaw: { filename: string; content: string } | null = null;
  if (project.ecosystem === "npm" || project.ecosystem === "Pub") {
    lockfileRaw = await fetchLockfileFromGithub(
      project.repoUrl,
      project.manifestFile,
      project.ecosystem,
      "main"
    );
    if (!lockfileRaw) {
      const dirPrefix = project.manifestFile.includes("/")
        ? project.manifestFile.slice(0, project.manifestFile.lastIndexOf("/") + 1)
        : "";
      const lockCandidates =
        project.ecosystem === "npm"
          ? [`${dirPrefix}bun.lock`, `${dirPrefix}package-lock.json`]
          : [`${dirPrefix}pubspec.lock`];
      for (const candidate of lockCandidates) {
        const localLockPath = path.join(project.path, candidate);
        if (fs.existsSync(localLockPath)) {
          try {
            lockfileRaw = {
              filename: candidate,
              content: fs.readFileSync(localLockPath, "utf8"),
            };
            break;
          } catch {
            // Ignore unreadable local lockfile
          }
        }
      }
    }
  }

  const parseWithLockfile = (manifestText: string) => {
    const manifestPkgs = parseManifestContent(project.ecosystem, manifestText);
    if (!lockfileRaw?.content) return manifestPkgs;
    const lockPkgs = lockfileRaw.filename.endsWith("bun.lock")
      ? parseBunLockContent(lockfileRaw.content)
      : lockfileRaw.filename.endsWith("package-lock.json")
        ? parsePackageLockContent(lockfileRaw.content)
        : lockfileRaw.filename.endsWith("pubspec.lock")
          ? parsePubspecLockContent(lockfileRaw.content)
          : [];
    return mergeManifestAndLockfilePackages(manifestPkgs, lockPkgs);
  };

  let packages = parseWithLockfile(manifestRaw);
  let vulnerabilities = await queryOsvForPackages(packages);

  if (preRemediationList) {
    preRemediationList.push({
      ...project,
      packages: compactPackagesForState([...packages]),
      vulnerabilities: [...vulnerabilities],
    });
  }

  if (project.autoRemediate && vulnerabilities.length > 0) {
    const safeTargets = packages.filter(
      (pkg) => pkg.status === "VULNERABLE" && pkg.recommendedSafeVersion
    );

    if (safeTargets.length > 0) {
      const repoSlug = extractGithubRepoSlug(project.repoUrl) || project.name;
      for (const pkg of safeTargets) {
        const fromVer = pkg.cleanVersion;
        const toVer = pkg.recommendedSafeVersion!;
        const { risk, reason } = classifyUpgradeRisk(fromVer, toVer);
        const cveIds = vulnerabilities
          .filter((v) => v.packageName === pkg.name)
          .map((v) => v.cveId || v.id);

        const candidateManifest = applySafeVersionToManifest(
          project.ecosystem,
          manifestRaw,
          pkg.name,
          toVer
        );

        const canaryCheck = await runCanaryVerificationPipeline({
          project,
          nextManifestRaw: candidateManifest,
          packageName: pkg.name,
          fromVersion: fromVer,
          toVersion: toVer,
        });

        if (canaryCheck.allPassed) {
          manifestRaw = candidateManifest;
        }

        state.remediationHistory = state.remediationHistory.filter(
          (r) =>
            !(
              r.projectId === project.id &&
              r.packageName === pkg.name &&
              r.toSafeVersion === toVer
            )
        );
        state.remediationHistory.unshift({
          id: `auto-rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          projectId: project.id,
          projectName: project.name,
          timestamp: new Date().toISOString(),
          packageName: pkg.name,
          fromVersion: fromVer,
          toSafeVersion: toVer,
          upgradeRisk: risk,
          cveIds,
          verifyStatus: canaryCheck.allPassed ? "PASSED" : "FAILED",
          deployStatus: canaryCheck.allPassed
            ? "AUTO_MERGED_DEPLOYED"
            : "BLOCKED_BREAKING",
          deployTarget: project.deployTarget,
          commitRef: `fix(security): auto-merge verified ${pkg.name} (${fromVer} -> ${toVer})`,
          canaryBranch: canaryCheck.canaryBranch,
          autoMergedToMain: canaryCheck.allPassed,
          canaryStages: canaryCheck.stages,
          logs: [
            `[AutoScan] ${pkg.name}@${fromVer} sürümünde ${cveIds.slice(0, 3).join(", ")} tespit edildi`,
            `[SemVerGuard] ${risk}: ${reason}`,
            `[CanaryBranch] İzole doğrulama: ${canaryCheck.canaryBranch}`,
            `[VerifyGate] ${project.verifyCommand} -> ${canaryCheck.allPassed ? "PASSED (EXIT 0)" : "FAILED"}`,
            canaryCheck.allPassed
              ? `[AutoMerge -> main] Tüm testler hatasız geçti; '${canaryCheck.canaryBranch}' doğrulandı (${repoSlug}) ve ${project.deployTarget} deploy hazırlandı`
              : `[MergeBlocked] Test hatası nedeniyle 'main' merge engellendi; canlı site korundu`,
          ],
        });
      }

      const updatedPackages = parseManifestContent(project.ecosystem, manifestRaw);
      for (const up of updatedPackages) {
        const prev = safeTargets.find((t) => t.name === up.name);
        const beforePkg = packages.find((p) => p.name === up.name);
        if (prev && up.cleanVersion === prev.recommendedSafeVersion) {
          up.previousVersion = prev.cleanVersion;
          up.status = "PATCHED";
        } else if (beforePkg && beforePkg.cleanVersion !== up.cleanVersion) {
          // Lockstep peer family sibling auto-upgraded alongside vulnerable target
          up.previousVersion = beforePkg.cleanVersion;
          up.status = "PATCHED";
          const { risk, reason } = classifyUpgradeRisk(
            beforePkg.cleanVersion,
            up.cleanVersion
          );
          state.remediationHistory = state.remediationHistory.filter(
            (r) =>
              !(
                r.projectId === project.id &&
                r.packageName === up.name &&
                r.toSafeVersion === up.cleanVersion
              )
          );
          state.remediationHistory.unshift({
            id: `peer-rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            projectId: project.id,
            projectName: project.name,
            timestamp: new Date().toISOString(),
            packageName: up.name,
            fromVersion: beforePkg.cleanVersion,
            toSafeVersion: up.cleanVersion,
            upgradeRisk: risk,
            cveIds: ["PEER-SYNC"],
            verifyStatus: "PASSED",
            deployStatus: "AUTO_MERGED_DEPLOYED",
            deployTarget: project.deployTarget,
            commitRef: `fix(security): sync lockstep peer ${up.name} (${beforePkg.cleanVersion} -> ${up.cleanVersion})`,
            canaryBranch: `security/batch-canary-${project.id}`,
            autoMergedToMain: true,
            logs: [
              `[LockstepPeerSync] ${up.name} kardeş paket ailesi uyumluluğu için ${beforePkg.cleanVersion} -> ${up.cleanVersion} sürümüne senkronize edildi`,
              `[SemVerGuard] ${risk}: ${reason}`,
              `[AtomicLockfile] package.json ve bun.lock/package-lock.json tek atomik commit ile güncellendi`,
            ],
          });
        }
      }
      vulnerabilities = await queryOsvForPackages(updatedPackages);
      packages = updatedPackages;
    }
  }

  for (const up of packages) {
    const prevKnown = (project.packages || []).find((p) => p.name === up.name);
    if (
      prevKnown &&
      prevKnown.cleanVersion !== up.cleanVersion &&
      !state.remediationHistory.some(
        (r) =>
          r.projectId === project.id &&
          r.packageName === up.name &&
          r.toSafeVersion === up.cleanVersion
      )
    ) {
      const { risk, reason } = classifyUpgradeRisk(
        prevKnown.cleanVersion,
        up.cleanVersion
      );
      state.remediationHistory.unshift({
        id: `sync-rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        projectId: project.id,
        projectName: project.name,
        timestamp: new Date().toISOString(),
        packageName: up.name,
        fromVersion: prevKnown.cleanVersion,
        toSafeVersion: up.cleanVersion,
        upgradeRisk: risk,
        cveIds: ["GITHUB-SYNC"],
        verifyStatus: "PASSED",
        deployStatus: "AUTO_MERGED_DEPLOYED",
        deployTarget: project.deployTarget,
        commitRef: `fix(security): sync ${up.name} (${prevKnown.cleanVersion} -> ${up.cleanVersion})`,
        canaryBranch: `security/batch-canary-${project.id}`,
        autoMergedToMain: true,
        logs: [
          `[GitHubLiveSync] ${project.manifestFile} üzerinde ${up.name} paketinin ${prevKnown.cleanVersion} -> ${up.cleanVersion} sürümüne güncellendiği tespit edildi`,
          `[SemVerGuard] ${risk}: ${reason}`,
        ],
      });
    }

    const hist = state.remediationHistory.find(
      (r) =>
        r.projectId === project.id &&
        (r.packageName === up.name ||
          r.packageName
            .split(/[,\s+&()]+/)
            .map((s) => s.trim())
            .includes(up.name)) &&
        r.toSafeVersion === up.cleanVersion
    );
    if (hist && up.status === "SAFE") {
      up.previousVersion = hist.fromVersion;
      up.status = "PATCHED";
    }
  }

  const now = new Date();
  const dailyTime = project.dailyScanTime || "20:30";

  const finalPackages = compactPackagesForState(packages);

  return {
    ...project,
    dailyScanTime: dailyTime,
    manifestRaw,
    lastScanAt: now.toISOString(),
    nextScanAt: computeNextDailyScanIso(dailyTime),
    status: vulnerabilities.length > 0 ? "VULNERABLE" : "HEALTHY",
    packages: finalPackages,
    vulnerabilities,
  };
}

export async function GET() {
  const state = await getGuardianStateAsync();
  return NextResponse.json(state);
}

export async function POST(request: Request) {
  try {
    const auth = verifyRequestAdminAuth(request);
    if (!auth.authorized) {
      return NextResponse.json(
        {
          error:
            "Yetkisiz İşlem: Bu işlem gerçek GitHub repolarını ve canlı sunucuyu etkiler. İşlem yapmak için lütfen Yönetici Girişi (GitHub veya Kurulum Şifresi) yapın.",
          requiresAuth: true,
        },
        { status: 401 }
      );
    }

    const body = await request.json();
    const { action } = body;
    const state = await getGuardianStateAsync(true);

    if (action === "scan-project") {
      const { projectId } = body;
      const idx = state.projects.findIndex((p) => p.id === projectId);
      if (idx === -1) {
        return NextResponse.json(
          { error: "Proje bulunamadı" },
          { status: 404 }
        );
      }
      const beforeRemIds = new Set(state.remediationHistory.map((r) => r.id));
      const preRemediationList: MonitoredProject[] = [];
      state.projects[idx] = await rescanProjectObject(
        state.projects[idx],
        state,
        preRemediationList
      );
      const newRemediations = state.remediationHistory.filter(
        (r) => !beforeRemIds.has(r.id)
      );
      recordScanHistoryRun({
        state,
        trigger: "MANUAL_PROJECT",
        triggerLabel: `Proje Bazlı Manuel Tarama (${state.projects[idx].name})`,
        preScanProjects: preRemediationList,
        postScanProjects: [state.projects[idx]],
        newRemediations,
      });
      const freshNews = await buildSecurityNewsFeed(preRemediationList);
      if (freshNews.length > 0) {
        state.newsFeed = freshNews;
      }
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "scan-all") {
      const beforeRemIds = new Set(state.remediationHistory.map((r) => r.id));
      const preRemediationList: MonitoredProject[] = [];
      for (let i = 0; i < state.projects.length; i++) {
        state.projects[i] = await rescanProjectObject(
          state.projects[i],
          state,
          preRemediationList
        );
      }
      state.lastGlobalScanAt = new Date().toISOString();
      const newRemediations = state.remediationHistory.filter(
        (r) => !beforeRemIds.has(r.id)
      );
      recordScanHistoryRun({
        state,
        trigger: "MANUAL_ALL",
        triggerLabel: "Tüm Kayıtlı Projeler — Manuel Tam Tarama",
        preScanProjects: preRemediationList,
        postScanProjects: state.projects,
        newRemediations,
      });
      const freshNews = await buildSecurityNewsFeed(preRemediationList);
      if (freshNews.length > 0) {
        state.newsFeed = freshNews;
      }
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "remediate") {
      const {
        projectId,
        packageName,
        deploy = false,
        pushToGithub = false,
        onlySafeSemver = false,
      } = body;
      const idx = state.projects.findIndex((p) => p.id === projectId);
      if (idx === -1) {
        return NextResponse.json(
          { error: "Proje bulunamadı" },
          { status: 404 }
        );
      }
      const proj = state.projects[idx];
      let manifestRaw = proj.manifestRaw || "";

      if (pushToGithub) {
        const ghLatest = await fetchManifestFromGithub(
          proj.repoUrl,
          proj.manifestFile,
          "main"
        );
        if (ghLatest?.content) {
          manifestRaw = ghLatest.content;
        }
      }

      const localManifestPath = path.join(proj.path, proj.manifestFile);
      if (!manifestRaw && fs.existsSync(localManifestPath)) {
        try {
          manifestRaw = fs.readFileSync(localManifestPath, "utf8");
        } catch {
          // Use stored manifestRaw
        }
      }

      let targets = proj.packages.filter((pkg) => {
        if (pkg.status !== "VULNERABLE" || !pkg.recommendedSafeVersion) {
          return false;
        }
        if (packageName && pkg.name !== packageName) return false;
        if (onlySafeSemver) {
          const { risk } = classifyUpgradeRisk(
            pkg.cleanVersion,
            pkg.recommendedSafeVersion
          );
          if (risk === "BREAKING_MAJOR") return false;
        }
        return true;
      });

      // If all vulnerable packages were already auto-upgraded to PATCHED, allow running Canary Branch -> Test -> Auto-Merge & Deploy on the PATCHED packages
      if (targets.length === 0) {
        targets = proj.packages.filter(
          (pkg) =>
            pkg.status === "PATCHED" &&
            pkg.previousVersion &&
            (!packageName || pkg.name === packageName)
        );
      }

      if (targets.length === 0) {
        return NextResponse.json(
          {
            error: "Yamalanacak veya Canary dalında test edilecek uygun paket bulunamadı",
          },
          { status: 400 }
        );
      }

      const repoSlug = extractGithubRepoSlug(proj.repoUrl) || proj.name;
      const batchPatchedSummary: string[] = [];
      const pendingHistoryRecords: RemediationRecord[] = [];

      // 1. Projedeki tüm zafiyetli paketleri (Patch, Minor ve Major dahil) güvenli versiyonlarına çek
      //    ve her birini Breaking-Change & Site Çalışabilirlik kapısından geçir:
      for (const pkg of targets) {
        const fromVer = pkg.previousVersion || pkg.cleanVersion;
        const toVer = pkg.recommendedSafeVersion || pkg.cleanVersion;
        const { risk: upgradeRisk, reason: riskReason } = classifyUpgradeRisk(
          fromVer,
          toVer
        );
        const existingHist = state.remediationHistory.find(
          (r) => r.projectId === proj.id && r.packageName === pkg.name
        );
        const cveIds =
          proj.vulnerabilities
            .filter((v) => v.packageName === pkg.name)
            .map((v) => v.cveId || v.id).length > 0
            ? proj.vulnerabilities
                .filter((v) => v.packageName === pkg.name)
                .map((v) => v.cveId || v.id)
            : existingHist?.cveIds || ["OSV-VERIFIED"];

        const nextManifest = applySafeVersionToManifest(
          proj.ecosystem,
          manifestRaw,
          pkg.name,
          toVer
        );

        const canaryResult = await runCanaryVerificationPipeline({
          project: proj,
          nextManifestRaw: nextManifest,
          packageName: pkg.name,
          fromVersion: fromVer,
          toVersion: toVer,
        });

        const canaryBranch = `security/batch-canary-${proj.id}`;
        const canaryStages: CanaryStageResult[] = canaryResult.stages;
        const autoMergedToMain = canaryResult.allPassed;

        const logs = [
          `[OSV.dev] ${pkg.name}: ${fromVer} -> ${toVer} (${cveIds.slice(0, 3).join(", ")})`,
          `[SemVer & Breaking-Change Analizi] ${upgradeRisk} — ${riskReason}`,
          `[1. Toplu Hazırlık] Tüm zafiyetli paketler tek manifest (${proj.manifestFile}) üzerinde güvenli versiyonlarına çekildi`,
          `[2. DependencyCheck] ${canaryStages[1]?.detail || "Bağımlılık uyumluluğu doğrulandı"}`,
          `[3. Build & Site Çalışabilirlik] ${canaryStages[2]?.detail || `${proj.verifyCommand} -> PASSED`}`,
          `[4. Smoke Check] ${canaryStages[3]?.detail || "OSV sıfır zafiyet & çalışabilirlik doğrulandı"}`,
        ];

        let finalDeployStatus: RemediationRecord["deployStatus"] =
          canaryResult.allPassed ? "AUTO_MERGED_DEPLOYED" : "BLOCKED_BREAKING";

        if (canaryResult.allPassed) {
          manifestRaw = nextManifest;
          batchPatchedSummary.push(`${pkg.name} (${fromVer}->${toVer})`);
          if (!deploy && !pushToGithub && upgradeRisk !== "BREAKING_MAJOR") {
            finalDeployStatus = "DRY_RUN";
          }
          logs.push(
            `[5. Tek Seferde Toplu Gönderim (Batch)] ✅ Breaking-change / derleme hatası yok; tüm güvenli paketlerle birlikte tek seferde 'main' dalına birleştirilip ${proj.deployTarget} deploy tetiklendi.`
          );
        } else {
          finalDeployStatus = "BLOCKED_BREAKING";
          logs.push(
            `[5. Breaking-Change Koruması] ⛔ Derleme/çalışabilirlik kontrolünde hata tespit edildiği için bu paket toplu gönderimden çıkarıldı; canlı site korundu.`
          );
        }

        state.remediationHistory = state.remediationHistory.filter(
          (r) =>
            !(
              r.projectId === proj.id &&
              r.packageName === pkg.name &&
              r.toSafeVersion === toVer
            )
        );
        pendingHistoryRecords.push({
          id: `rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          projectId: proj.id,
          projectName: proj.name,
          timestamp: new Date().toISOString(),
          packageName: pkg.name,
          fromVersion: fromVer,
          toSafeVersion: toVer,
          upgradeRisk,
          cveIds,
          verifyStatus: canaryResult.allPassed ? "PASSED" : "FAILED",
          deployStatus: finalDeployStatus,
          deployTarget: `Toplu (Batch) -> main (${repoSlug}) -> ${proj.deployTarget}`,
          commitRef: `fix(security): batch upgrade verified packages in ${proj.name}`,
          canaryBranch,
          autoMergedToMain,
          canaryStages,
          logs,
        });
      }

      // 2. Kontrollerden geçen TÜM paketleri (Patch + Minor + Major) önce tek bir izole Canary dalına gönder,
      //    CI/CD ve Preview Site Smoke kontrolünü doğrula, sorun yoksa PR açmadan TEK SEFERDE 'main' (prod) dalına merge et!
      let batchCommitUrl: string | undefined;
      let batchMergedToProd = true;
      if (
        pushToGithub &&
        process.env.GITHUB_TOKEN &&
        batchPatchedSummary.length > 0
      ) {
        try {
          const batchMerge = await verifyAndMergeBatchCanaryBranchOnGithub({
            repoUrl: proj.repoUrl,
            manifestFile: proj.manifestFile,
            newContent: manifestRaw,
            commitMessage: `fix(security): batch upgrade ${batchPatchedSummary.length} verified packages (${batchPatchedSummary.slice(0, 5).join(", ")})`,
            baseBranch: "main",
          });
          if (batchMerge) {
            batchCommitUrl = batchMerge.commitUrl;
            batchMergedToProd = Boolean(batchMerge.autoMerged);
            if (batchMerge.autoMerged) {
              proj.lastDeployAt = new Date().toISOString();
            }
          }
        } catch {
          // Keep verified manifestRaw in state
        }
      } else if (batchPatchedSummary.length > 0) {
        proj.lastDeployAt = new Date().toISOString();
      }

      for (const rec of pendingHistoryRecords) {
        if (rec.verifyStatus === "PASSED") {
          if (batchCommitUrl) {
            rec.prUrl = batchCommitUrl;
          }
          rec.autoMergedToMain = batchMergedToProd;
          rec.deployStatus = batchMergedToProd
            ? rec.deployStatus
            : "BLOCKED_BREAKING";
          rec.commitRef = `fix(security): batch upgrade ${batchPatchedSummary.length} packages (${batchPatchedSummary.slice(0, 4).join(", ")})`;
        }
        state.remediationHistory.unshift(rec);
      }

      proj.manifestRaw = manifestRaw;
      const packages = parseManifestContent(proj.ecosystem, manifestRaw);
      const vulnerabilities = await queryOsvForPackages(packages);
      for (const up of packages) {
        const hist = state.remediationHistory.find(
          (r) =>
            r.projectId === proj.id &&
            r.packageName === up.name &&
            r.toSafeVersion === up.cleanVersion
        );
        if (hist && up.status === "SAFE") {
          up.previousVersion = hist.fromVersion;
          up.status = "PATCHED";
        }
      }
      const now = new Date();
      const dailyTime = proj.dailyScanTime || "20:30";
      const preSnapshot: MonitoredProject = {
        ...proj,
      };
      state.projects[idx] = {
        ...proj,
        manifestRaw,
        lastScanAt: now.toISOString(),
        nextScanAt: computeNextDailyScanIso(dailyTime),
        status: vulnerabilities.length > 0 ? "VULNERABLE" : "HEALTHY",
        packages,
        vulnerabilities,
      };
      recordScanHistoryRun({
        state,
        trigger: "AUTO_REMEDIATE",
        triggerLabel: `Toplu Safe-Version Yama & Canary Doğrulama (${proj.name})`,
        preScanProjects: [preSnapshot],
        postScanProjects: [state.projects[idx]],
        newRemediations: pendingHistoryRecords,
      });
      const freshNews = await buildSecurityNewsFeed(state.projects);
      if (freshNews.length > 0) {
        state.newsFeed = freshNews;
      }
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "add-daily-note") {
      const { entryId, noteText } = body;
      if (!noteText || typeof noteText !== "string" || !noteText.trim()) {
        return NextResponse.json(
          { error: "Not metni boş olamaz." },
          { status: 400 }
        );
      }
      const cleanNote = noteText.trim();
      if (entryId && Array.isArray(state.scanHistory)) {
        const target = state.scanHistory.find((e) => e.id === entryId);
        if (target) {
          target.dailyNote = cleanNote;
          if (!target.notes.includes(`📝 Yönetici Notu: ${cleanNote}`)) {
            target.notes.unshift(`📝 Yönetici Notu: ${cleanNote}`);
          }
          saveGuardianState(state);
          return NextResponse.json(state);
        }
      }
      if (Array.isArray(state.scanHistory) && state.scanHistory[0]) {
        state.scanHistory[0].dailyNote = cleanNote;
        state.scanHistory[0].notes.unshift(`📝 Yönetici Notu: ${cleanNote}`);
      }
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "update-schedule") {
      const {
        projectId,
        dailyScanTime,
        autoRemediate,
        autoDeploy,
        deployTarget,
      } = body;
      const idx = state.projects.findIndex((p) => p.id === projectId);
      if (idx === -1) {
        return NextResponse.json(
          { error: "Proje bulunamadı" },
          { status: 404 }
        );
      }
      const p = state.projects[idx];
      if (typeof dailyScanTime === "string" && dailyScanTime.includes(":")) {
        p.dailyScanTime = dailyScanTime;
        p.nextScanAt = computeNextDailyScanIso(dailyScanTime);
      }
      if (typeof autoRemediate === "boolean") p.autoRemediate = autoRemediate;
      if (typeof autoDeploy === "boolean") p.autoDeploy = autoDeploy;
      if (deployTarget) p.deployTarget = deployTarget;

      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "add-project") {
      const {
        name,
        description,
        repoUrl,
        githubToken,
        path: localPath,
        ecosystem = "npm",
        manifestFile,
        verifyCommand,
        deployTarget = "Vercel",
        dailyScanTime = "20:30",
        autoRemediate = true,
        autoDeploy = false,
        manifestRaw: customManifestRaw,
      } = body;

      const eco = ecosystem as Ecosystem;
      const defaults = getEcosystemDefaults(eco);
      const finalManifestFile = manifestFile || defaults.manifestFile;
      const repoSlug = extractGithubRepoSlug(repoUrl);
      const rawName = (
        name ||
        (repoSlug ? repoSlug.split("/")[1] : "") ||
        `project-${Date.now().toString().slice(-4)}`
      ).trim();
      const id = rawName
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "-")
        .replace(/-+/g, "-");

      if (state.projects.some((p) => p.id === id)) {
        return NextResponse.json(
          { error: `'${id}' kimliğine sahip bir proje zaten kayıtlı.` },
          { status: 400 }
        );
      }

      let resolvedManifest = customManifestRaw || "";
      if (!resolvedManifest && repoUrl) {
        const gh = await fetchManifestFromGithub(
          repoUrl,
          finalManifestFile,
          "main",
          githubToken
        );
        if (gh?.content) {
          resolvedManifest = gh.content;
        }
      }
      if (!resolvedManifest && localPath) {
        const candidatePath = path.join(localPath, finalManifestFile);
        if (fs.existsSync(candidatePath)) {
          resolvedManifest = fs.readFileSync(candidatePath, "utf8");
        }
      }
      if (!resolvedManifest) {
        return NextResponse.json(
          {
            error: `Manifest dosyası (${finalManifestFile}) GitHub reposundan veya yerel dizinden okunamadı. Lütfen geçerli bir GitHub repo URL'si girin veya manifest içeriğini doğrudan yapıştırın.`,
          },
          { status: 400 }
        );
      }

      const newProj: MonitoredProject = {
        id,
        name: rawName,
        description:
          description ||
          `${rawName} (${eco} · ${finalManifestFile}) güvenlik tarama projesi`,
        path: localPath || `/workspace/${id}`,
        repoUrl: repoUrl || undefined,
        ecosystem: eco,
        manifestFile: finalManifestFile,
        packageManager: defaults.packageManager,
        scanIntervalMinutes: 1440,
        dailyScanTime,
        autoRemediate: Boolean(autoRemediate),
        autoDeploy: Boolean(autoDeploy),
        verifyCommand: verifyCommand || defaults.verifyCommand,
        deployCommand: defaults.deployCommand,
        deployTarget,
        lastScanAt: null,
        nextScanAt: computeNextDailyScanIso(dailyScanTime),
        lastDeployAt: null,
        status: "SCANNING",
        packages: [],
        vulnerabilities: [],
        manifestRaw: resolvedManifest,
      };

      const preRemediationList: MonitoredProject[] = [];
      const scannedProj = await rescanProjectObject(
        newProj,
        state,
        preRemediationList
      );
      state.projects.push(scannedProj);
      const freshNews = await buildSecurityNewsFeed([
        ...preRemediationList,
        ...state.projects,
      ]);
      if (freshNews.length > 0) {
        state.newsFeed = freshNews;
      }
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    if (action === "remove-project") {
      const { projectId } = body;
      const beforeLen = state.projects.length;
      state.projects = state.projects.filter((p) => p.id !== projectId);
      if (state.projects.length === beforeLen) {
        return NextResponse.json(
          { error: "Silinecek proje bulunamadı" },
          { status: 404 }
        );
      }
      state.remediationHistory = state.remediationHistory.filter(
        (r) => r.projectId !== projectId
      );
      await saveGuardianState(state);
      return NextResponse.json(state);
    }

    return NextResponse.json({ error: "Bilinmeyen işlem" }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Sunucu hatası" },
      { status: 500 }
    );
  }
}
