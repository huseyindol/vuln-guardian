import nodemailer from "nodemailer";

export interface EmailFindingRow {
  projectName: string;
  packageName: string;
  dependencyPath?: string;
  isDirect: boolean;
  installedVersion: string;
  recommendedSafeVersion: string | null;
  severity: string;
  cveIds: string[];
  summary: string;
  referenceUrl?: string;
}

export interface PreRemediationAlertPayload {
  scannedAtIso: string;
  totalProjects: number;
  vulnerableProjectsCount: number;
  totalVulnerabilities: number;
  severityCounts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
  findings: EmailFindingRow[];
  dashboardUrl?: string;
}

export interface PostDeployProjectResult {
  projectId: string;
  projectName: string;
  repoUrl?: string;
  beforeVulns: number;
  afterVulns: number;
  upgradedPackages: Array<{
    packageName: string;
    fromVersion: string;
    toVersion: string;
    viaOverride?: boolean;
  }>;
  blockedPackages: Array<{
    packageName: string;
    fromVersion: string;
    toVersion: string;
    reason: string;
  }>;
  manualOnlyPackages: Array<{
    packageName: string;
    installedVersion: string;
    cveIds: string[];
    reason: string;
  }>;
  commitSha?: string;
  commitUrl?: string;
  deployStatus: "SUCCESS" | "FAILED" | "SKIPPED" | "NOT_REQUIRED";
  deployUrl?: string;
  httpStatus?: number | null;
}

export interface PostDeployVerificationPayload {
  completedAtIso: string;
  totalBeforeVulns: number;
  totalAfterVulns: number;
  totalUpgradedPackages: number;
  projects: PostDeployProjectResult[];
  dashboardUrl?: string;
}

function escapeHtml(str: string): string {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getMailConfig() {
  const user = (process.env.GMAIL_USER || "huseyindol@gmail.com").trim();
  const pass = (process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, "");
  const to = (process.env.ALERT_EMAIL_TO || user).trim();
  return { user, pass, to };
}

function formatIstanbulDateTime(iso: string): string {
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

function severityColor(sev: string): string {
  switch (sev.toUpperCase()) {
    case "CRITICAL":
      return "#dc2626";
    case "HIGH":
      return "#ea580c";
    case "MEDIUM":
    case "MODERATE":
      return "#d97706";
    default:
      return "#2563eb";
  }
}

async function sendGmailMessage(
  subject: string,
  html: string,
  text: string
): Promise<{ sent: boolean; messageId?: string; reason?: string }> {
  const { user, pass, to } = getMailConfig();
  if (!pass) {
    return { sent: false, reason: "GMAIL_APP_PASSWORD not configured" };
  }

  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 465,
    secure: true,
    auth: { user, pass },
  });

  const info = await transporter.sendMail({
    from: `"VulnGuardian Güvenlik" <${user}>`,
    to,
    subject,
    text,
    html,
  });

  return { sent: true, messageId: info.messageId };
}

export async function sendPreRemediationAlertEmail(
  payload: PreRemediationAlertPayload
): Promise<{ sent: boolean; messageId?: string; reason?: string }> {
  const dashboardUrl =
    payload.dashboardUrl || "https://skillstudio-zeta.vercel.app";
  const impactedProjects = Array.from(
    new Set(payload.findings.map((f) => f.projectName))
  );
  const subject = `[VulnGuardian] ⚠️ ${payload.totalVulnerabilities} Zafiyet Tespit Edildi (${impactedProjects.join(", ")}) — Otomatik Yama Başlatıldı`;

  const rowsHtml = payload.findings
    .map((f) => {
      const badgeColor = severityColor(f.severity);
      const pathText = f.isDirect
        ? "Doğrudan (package.json)"
        : f.dependencyPath
          ? `Alt Bağımlılık (${f.dependencyPath})`
          : "Alt Bağımlılık (bun.lock)";
      const targetText = f.recommendedSafeVersion
        ? `<code>${escapeHtml(f.recommendedSafeVersion)}</code>`
        : `<span style="color:#92400e;font-weight:600;">Yeni Sürüm Yayınlanmadı (Güncellenemiyor)</span>`;
      const cves = f.cveIds.slice(0, 3).map(escapeHtml).join(", ");

      return `
        <tr>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-weight:600;">${escapeHtml(f.projectName)}</td>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;">
            <code>${escapeHtml(f.packageName)}</code><br/>
            <span style="font-size:11px;color:#6b7280;">${escapeHtml(pathText)}</span>
          </td>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;"><code>${escapeHtml(f.installedVersion)}</code></td>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;">${targetText}</td>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;">
            <span style="display:inline-block;padding:2px 8px;border-radius:4px;background:${badgeColor};color:#fff;font-size:11px;font-weight:700;">${escapeHtml(f.severity)}</span>
          </td>
          <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:12px;">
            ${f.referenceUrl ? `<a href="${escapeHtml(f.referenceUrl)}" style="color:#2563eb;text-decoration:none;">${cves}</a>` : cves}
            <div style="color:#4b5563;margin-top:2px;">${escapeHtml(f.summary.slice(0, 140))}</div>
          </td>
        </tr>
      `;
    })
    .join("");

  const html = `
    <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
      <div style="background:#111827;color:#ffffff;padding:20px 24px;">
        <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:#f87171;font-weight:700;">VulnGuardian — Ön Uyarı Raporu (Aşama 1/2)</div>
        <h1 style="margin:6px 0 0;font-size:20px;">${payload.totalVulnerabilities} Güvenlik Zafiyeti Tespit Edildi</h1>
        <p style="margin:6px 0 0;font-size:13px;color:#d1d5db;">Tarama Zamanı: ${escapeHtml(formatIstanbulDateTime(payload.scannedAtIso))} (TSİ) · ${payload.vulnerableProjectsCount}/${payload.totalProjects} projede bulgu</p>
      </div>
      <div style="padding:20px 24px;">
        <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px;">
          <span style="padding:6px 12px;border-radius:6px;background:#fef2f2;color:#b91c1c;font-weight:700;font-size:13px;">CRITICAL: ${payload.severityCounts.CRITICAL}</span>
          <span style="padding:6px 12px;border-radius:6px;background:#fff7ed;color:#c2410c;font-weight:700;font-size:13px;">HIGH: ${payload.severityCounts.HIGH}</span>
          <span style="padding:6px 12px;border-radius:6px;background:#fffbeb;color:#b45309;font-weight:700;font-size:13px;">MEDIUM: ${payload.severityCounts.MEDIUM}</span>
          <span style="padding:6px 12px;border-radius:6px;background:#eff6ff;color:#1d4ed8;font-weight:700;font-size:13px;">LOW: ${payload.severityCounts.LOW}</span>
        </div>
        <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">
          Günlük lockfile (<code>bun.lock</code>) ve manifest taramasında aşağıdaki zafiyetler tespit edildi. Otomatik güvenli sürüm yükseltme, test doğrulama, repo güncelleme ve deploy süreci şimdi başlatıldı; işlem tamamlandıktan sonra doğrulama raporu ayrıca mail olarak gönderilecektir.
        </p>
        ${
          payload.findings.some((f) => !f.recommendedSafeVersion)
            ? `<div style="margin:0 0 16px;padding:12px 14px;background:#fffbeb;border:1px solid #fcd34d;border-left:4px solid #d97706;border-radius:6px;font-size:13px;line-height:1.5;color:#78350f;">ℹ️ <strong>Not:</strong> "Yeni Sürüm Yayınlanmadı" olarak işaretlenen paket(ler) için geliştiricisi henüz yeni bir sürüm çıkarmamıştır (bildirimi hata olarak görmüyor veya bilerek güncellemiyor olabilir). Çalışan sistemi etkilememek için başka bir pakete geçiş yapılmayacak; yalnızca yeni sürümü bulunan diğer paketler güncellenecektir.</div>`
            : ""
        }
        <table style="width:100%;border-collapse:collapse;font-size:13px;text-align:left;">
          <thead>
            <tr style="background:#f9fafb;border-bottom:2px solid #e5e7eb;">
              <th style="padding:10px;">Proje</th>
              <th style="padding:10px;">Paket / Yol</th>
              <th style="padding:10px;">Mevcut</th>
              <th style="padding:10px;">Hedef Safe</th>
              <th style="padding:10px;">Önem</th>
              <th style="padding:10px;">CVE / GHSA & Özet</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
        <div style="margin-top:20px;text-align:right;">
          <a href="${escapeHtml(dashboardUrl)}" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Komut Merkezini Aç →</a>
        </div>
      </div>
    </div>
  `;

  const textLines = [
    `VulnGuardian Ön Uyarı Raporu (${formatIstanbulDateTime(payload.scannedAtIso)} TSİ)`,
    `Toplam ${payload.totalVulnerabilities} zafiyet (${payload.vulnerableProjectsCount}/${payload.totalProjects} proje)`,
    `CRITICAL: ${payload.severityCounts.CRITICAL} | HIGH: ${payload.severityCounts.HIGH} | MEDIUM: ${payload.severityCounts.MEDIUM} | LOW: ${payload.severityCounts.LOW}`,
    "",
    ...payload.findings.map(
      (f) =>
        `- [${f.severity}] ${f.projectName} | ${f.packageName}@${f.installedVersion} -> ${f.recommendedSafeVersion || "Yeni Sürüm Yayınlanmadı — Güncellenemiyor"} (${f.cveIds.slice(0, 3).join(", ")})`
    ),
    "",
    `Dashboard: ${dashboardUrl}`,
  ];

  return sendGmailMessage(subject, html, textLines.join("\n"));
}

export async function sendPostDeployVerificationEmail(
  payload: PostDeployVerificationPayload
): Promise<{ sent: boolean; messageId?: string; reason?: string }> {
  const dashboardUrl =
    payload.dashboardUrl || "https://skillstudio-zeta.vercel.app/history";
  const allClean =
    payload.totalAfterVulns === 0 &&
    payload.projects.every((p) => p.deployStatus !== "FAILED");
  const allRemainingNoNewVersion =
    payload.totalAfterVulns > 0 &&
    payload.projects.every((p) => p.deployStatus !== "FAILED") &&
    payload.projects.every(
      (p) =>
        p.blockedPackages.length === 0 &&
        (p.afterVulns === 0 || p.manualOnlyPackages.length > 0)
    );

  const subject = allClean
    ? `[VulnGuardian] ✅ Repolar Güncellendi, Deploy Edildi ve Güvenli (0 Zafiyet)`
    : allRemainingNoNewVersion
      ? `[VulnGuardian] ℹ️ Yama & Deploy Tamamlandı — Kalan ${payload.totalAfterVulns} Zafiyet İçin Paketin Yeni Sürümü Yayınlanmadı`
      : `[VulnGuardian] ⚠️ Yama & Deploy Tamamlandı — ${payload.totalAfterVulns} Zafiyet Kaldı`;

  const headerBg = allClean ? "#065f46" : "#92400e";
  const headerAccent = allClean ? "#a7f3d0" : "#fde68a";
  const headerTitle = allClean
    ? "Tüm Güncellemeler Deploy Edildi — Sistem Güvenli (0 Zafiyet)"
    : `Yama & Deploy Tamamlandı — ${payload.totalAfterVulns} Açık Zafiyet Kaldı`;

  const projectCardsHtml = payload.projects
    .map((p) => {
      const upgradedList =
        p.upgradedPackages.length > 0
          ? p.upgradedPackages
              .map(
                (u) =>
                  `<li><code>${escapeHtml(u.packageName)}</code>: <code>${escapeHtml(u.fromVersion)}</code> → <code>${escapeHtml(u.toVersion)}</code>${u.viaOverride ? " <em>(override)</em>" : ""}</li>`
              )
              .join("")
          : "<li>Bu çalışmada paket yükseltmesi yapılmadı.</li>";

      const blockedList =
        p.blockedPackages.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fef2f2;border-left:3px solid #dc2626;font-size:12px;">
              <strong>Test/Derleme Hatası Nedeniyle Engellenenler:</strong>
              <ul style="margin:4px 0 0 16px;padding:0;">
                ${p.blockedPackages
                  .map(
                    (b) =>
                      `<li><code>${escapeHtml(b.packageName)}</code> (${escapeHtml(b.fromVersion)} → ${escapeHtml(b.toVersion)}): ${escapeHtml(b.reason.slice(0, 220))}</li>`
                  )
                  .join("")}
              </ul>
            </div>`
          : "";

      const manualList =
        p.manualOnlyPackages.length > 0
          ? `<div style="margin-top:8px;padding:8px 10px;background:#fffbeb;border-left:3px solid #d97706;font-size:12px;">
              <strong>Paketin Yeni Sürümü Yayınlanmadığı İçin Güncellenemeyenler (${p.manualOnlyPackages.length}):</strong>
              <p style="margin:4px 0 6px;color:#78350f;">Bu paket(ler) için geliştiricisi tarafından henüz yeni bir sürüm yayınlanmamıştır (geliştirici hatanın olmadığını düşünüp bilerek güncellemiyor olabilir). Farklı bir çalışma sistemini etkilememek adına başka bir pakete otomatik geçiş yapılmamıştır.</p>
              <ul style="margin:4px 0 0 16px;padding:0;">
                ${p.manualOnlyPackages
                  .map(
                    (m) =>
                      `<li><code>${escapeHtml(m.packageName)}@${escapeHtml(m.installedVersion)}</code> (${m.cveIds.slice(0, 3).map(escapeHtml).join(", ")}): ${escapeHtml(m.reason)}</li>`
                  )
                  .join("")}
              </ul>
            </div>`
          : "";

      const deployBadge =
        p.deployStatus === "SUCCESS"
          ? `<span style="color:#065f46;font-weight:700;">✅ Production Deploy Başarılı${p.httpStatus ? ` (HTTP ${p.httpStatus})` : ""}</span>`
          : p.deployStatus === "FAILED"
            ? `<span style="color:#dc2626;font-weight:700;">❌ Deploy Başarısız</span>`
            : `<span style="color:#4b5563;">Değişiklik Yok / Atlandı</span>`;

      return `
        <div style="border:1px solid #e5e7eb;border-radius:8px;padding:14px 16px;margin-bottom:14px;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
            <strong style="font-size:15px;">${escapeHtml(p.projectName)}</strong>
            <span style="font-size:12px;font-weight:700;padding:3px 10px;border-radius:999px;background:${p.afterVulns === 0 ? "#d1fae5;color:#065f46" : "#fef3c7;color:#92400e"};">
              Önce: ${p.beforeVulns} zafiyet → Sonra: ${p.afterVulns} zafiyet
            </span>
          </div>
          <div style="font-size:13px;margin-bottom:6px;">
            <strong>Deploy:</strong> ${deployBadge}
            ${p.deployUrl ? ` · <a href="${escapeHtml(p.deployUrl)}" style="color:#2563eb;">Canlı URL</a>` : ""}
            ${p.commitUrl ? ` · <a href="${escapeHtml(p.commitUrl)}" style="color:#2563eb;">Commit (${escapeHtml(p.commitSha || "main")})</a>` : ""}
          </div>
          <div style="font-size:13px;">
            <strong>Yükseltilen Paketler (${p.upgradedPackages.length}):</strong>
            <ul style="margin:4px 0 0 18px;padding:0;">${upgradedList}</ul>
          </div>
          ${blockedList}
          ${manualList}
        </div>
      `;
    })
    .join("");

  const html = `
    <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:0 auto;color:#111827;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
      <div style="background:${headerBg};color:#ffffff;padding:20px 24px;">
        <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:${headerAccent};font-weight:700;">VulnGuardian — Deploy Sonrası Doğrulama Raporu (Aşama 2/2)</div>
        <h1 style="margin:6px 0 0;font-size:20px;">${escapeHtml(headerTitle)}</h1>
        <p style="margin:6px 0 0;font-size:13px;color:#e5e7eb;">Tamamlanma Zamanı: ${escapeHtml(formatIstanbulDateTime(payload.completedAtIso))} (TSİ)</p>
      </div>
      <div style="padding:20px 24px;">
        <p style="font-size:14px;line-height:1.5;color:#374151;margin-bottom:16px;">
          Güncellenen repolar tekrar klonlanıp <code>bun.lock</code> ve manifest dosyaları yeniden tarandı.
          Toplam bulgu: <strong>${payload.totalBeforeVulns}</strong> → Yükseltilen paket: <strong>${payload.totalUpgradedPackages}</strong> → Kalan açık zafiyet: <strong>${payload.totalAfterVulns}</strong>.
        </p>
        ${projectCardsHtml}
        <div style="margin-top:18px;text-align:right;">
          <a href="${escapeHtml(dashboardUrl)}" style="display:inline-block;padding:10px 16px;background:#111827;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600;">Tarama Geçmişini Gör →</a>
        </div>
      </div>
    </div>
  `;

  const textLines = [
    `VulnGuardian Deploy Sonrası Doğrulama Raporu (${formatIstanbulDateTime(payload.completedAtIso)} TSİ)`,
    `Önce: ${payload.totalBeforeVulns} zafiyet | Yükseltilen: ${payload.totalUpgradedPackages} paket | Sonra: ${payload.totalAfterVulns} zafiyet`,
    "",
    ...payload.projects.map(
      (p) =>
        `[${p.projectName}] ${p.beforeVulns} -> ${p.afterVulns} zafiyet | Deploy: ${p.deployStatus}${p.commitSha ? ` (${p.commitSha})` : ""} | Yükseltilen: ${p.upgradedPackages.map((u) => `${u.packageName}:${u.fromVersion}->${u.toVersion}`).join(", ") || "yok"}`
    ),
    "",
    `Tarama Geçmişi: ${dashboardUrl}`,
  ];

  return sendGmailMessage(subject, html, textLines.join("\n"));
}
