import {
  AlertTriangle,
  BookOpen,
  CalendarCheck2,
  CheckCircle2,
  Clock,
  Flame,
  GitBranch,
  Layers,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  Wrench,
} from 'lucide-react'
import { Button } from '@/components/boardui/base/buttons/button'
import { Chip, type ChipColor } from '@/components/boardui/base/badges/chip'
import { Modal, ModalBody, ModalFooter, ModalHeader } from '@/components/boardui/base/modal/modal'
import { cx } from '@/utils/cx'

interface GlossaryModalProps {
  open: boolean
  onClose: () => void
}

const METRICS: {
  title: string
  badge: string
  badgeColor: ChipColor
  icon: typeof ShieldAlert
  color: string
  oneLine: string
  practical: string
}[] = [
  {
    title: 'CVSS Score & Severity (0 – 10)',
    badge: 'Technical Damage Potential',
    badgeColor: 'rose',
    icon: ShieldAlert,
    color: 'text-status-rose-ink border-rose-400/25 bg-rose-500/10',
    oneLine: 'Measures how bad the impact would be if someone successfully abused the flaw.',
    practical:
      'Critical (9.0–10.0) and High (7.0–8.9) show severe technical risk, even before checking if attackers are actively targeting it.',
  },
  {
    title: 'EPSS % (30-Day Attack Probability)',
    badge: 'Real-World Threat Likelihood',
    badgeColor: 'purple',
    icon: TrendingUp,
    color: 'text-violet-800 dark:text-violet-300 border-violet-400/25 bg-violet-500/10',
    oneLine: 'Estimates the % chance that attackers will try to exploit this CVE in the next 30 days.',
    practical: 'Helps prioritize: a high EPSS % means real internet exploitation is likely or already happening.',
  },
  {
    title: 'CISA KEV (Known Exploited)',
    badge: 'Confirmed Real Attacks',
    badgeColor: 'orange',
    icon: Flame,
    color: 'text-status-amber-ink border-amber-400/25 bg-amber-500/10',
    oneLine: 'Official list of flaws verified to be actively used in real-world cyberattacks or ransomware.',
    practical: 'Auditors treat KEV vulnerabilities as highest priority requiring immediate remediation or formal mitigation.',
  },
  {
    title: 'Vendor Patched Date vs. Modified Date',
    badge: 'Fix Verification Timeline',
    badgeColor: 'lime',
    icon: CalendarCheck2,
    color: 'text-status-emerald-ink border-emerald-400/25 bg-emerald-500/10',
    oneLine: 'Record Modified is only when CVE text changed; Vendor Patched is the true date a fix was released.',
    practical: 'Use Vendor Patched Date + Advisory ID to prove to auditors exactly when a patch became available.',
  },
  {
    title: 'Backported Security Fix (Build / Release)',
    badge: 'Enterprise Linux Proof',
    badgeColor: 'blue',
    icon: GitBranch,
    color: 'text-status-sky-ink border-sky-400/25 bg-sky-500/10',
    oneLine:
      'Vendors copy a security patch into an older stable version so the base version stays unchanged while the build number goes up.',
    practical:
      'Always verify the full package release/build (e.g. openssl-3.0.7-28.el9_4), not just the major version 3.0.7.',
  },
  {
    title: 'Red Hat Errata: RHSA · RHBA · RHEA',
    badge: 'Vendor Advisory Codes',
    badgeColor: 'rose',
    icon: ShieldCheck,
    color: 'text-status-rose-ink border-rose-400/25 bg-rose-500/10',
    oneLine: 'RHSA fixes security flaws, RHBA fixes non-security bugs, and RHEA adds product improvements.',
    practical: 'RHSA (Red Hat Security Advisory) is the primary audit artifact proving a CVE was fixed on RHEL or OpenShift.',
  },
  {
    title: 'CISA SSVC (Act · Attend · Track)',
    badge: 'Patch Urgency Decision',
    badgeColor: 'cyan',
    icon: Wrench,
    color: 'text-accent-ink border-cyan-400/25 bg-cyan-500/10',
    oneLine: 'Turns technical threat signals into a clear action recommendation: Act now, Attend soon, or Track.',
    practical: 'Gives non-technical stakeholders an explicit urgency label aligned with CISA decision trees.',
  },
]

const STATUSES = [
  {
    title: 'Fixed / Patched',
    icon: CheckCircle2,
    color: 'text-status-emerald-ink border-emerald-400/25 bg-emerald-500/10',
    oneLine: 'The vendor has released a repaired software, firmware, BIOS, or driver version that eliminates the flaw.',
    practical: 'Update to the listed fixed version or apply the cited vendor patch to resolve audit findings.',
  },
  {
    title: 'Backported',
    icon: GitBranch,
    color: 'text-status-rose-ink border-rose-400/25 bg-rose-500/10',
    oneLine: 'Fixed inside the existing major software version by incrementing the OS package build/release number.',
    practical: 'Provide the installed RPM/DEB build string + RHSA/DSA/USN advisory as audit proof of remediation.',
  },
  {
    title: 'Fixed in a Different Release',
    icon: Layers,
    color: 'text-status-amber-ink border-amber-400/25 bg-amber-500/10',
    oneLine: 'The vendor fixed a newer or parallel release stream, while this specific release branch remains unfixed or deferred.',
    practical: 'Either upgrade to the fixed release stream (e.g. RHEL 9/10) or document compensating controls for the older branch.',
  },
  {
    title: 'Affected',
    icon: AlertTriangle,
    color: 'text-status-amber-ink border-amber-400/25 bg-amber-500/10',
    oneLine: 'The listed product, hardware, firmware, or OS version is vulnerable and does not yet show a vendor fix version.',
    practical: 'Monitor vendor advisories closely and apply vendor workarounds or network controls if applicable.',
  },
  {
    title: 'Not Affected (Unaffected)',
    icon: MinusCircle,
    color: 'text-text-secondary border-slate-500/25 bg-slate-500/10',
    oneLine: 'The vendor confirmed this specific version or product configuration does not contain or trigger the flaw.',
    practical: 'Valid audit justification to mark a scanner finding as non-applicable for that product version.',
  },
  {
    title: 'Will Not Fix / Fix Deferred / Out of Support / Under Investigation',
    icon: Clock,
    color: 'text-status-sky-ink border-sky-400/25 bg-sky-500/10',
    oneLine: 'Vendor either declined/postponed a patch (often legacy/low-risk), ended support, or is still analyzing impact.',
    practical: 'Use the vendor rationale statement to document risk acceptance, upgrade plans, or isolation controls.',
  },
]

export function GlossaryModal({ open, onClose }: GlossaryModalProps) {
  return (
    <Modal
      isOpen={open}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      size="xl"
      aria-label="Metrics, Vendor Statuses and Auditor Evidence Guide"
      className="max-h-[88vh] max-w-5xl rounded-2xl border-border-button-default bg-background-primary-default"
    >
      <ModalHeader
        title={
          <div className="flex items-center gap-3">
            <span className="mars-icon-box flex size-9 shrink-0 items-center justify-center">
              <BookOpen aria-hidden="true" className="size-4 text-accent-solid" />
            </span>
            <span id="glossary-modal-title" className="font-display text-title-3-semibold text-text-primary">
              Metrics, Vendor Statuses &amp; Auditor Evidence Guide
            </span>
          </div>
        }
        description="Simple one-line explanations and practical meaning for global technical and non-technical stakeholders"
        closeLabel="Close terminology guide"
        className="border-b border-separator-border pb-3"
      />

      <ModalBody className="glass-scroll space-y-6 px-6 py-4">
        <div>
          <h3 className="mb-3 font-display text-caption-1-semibold uppercase tracking-[0.1em] text-accent-ink">
            Vendor Vulnerability &amp; Remediation Statuses
          </h3>
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            {STATUSES.map((st) => {
              const Icon = st.icon
              return (
                <div
                  key={st.title}
                  className="flex flex-col gap-2 rounded-xl border border-border-button-default bg-background-secondary-default p-4"
                >
                  <div className="flex items-center gap-2.5">
                    <span className={cx('inline-flex size-8 shrink-0 items-center justify-center rounded-lg border', st.color)}>
                      <Icon aria-hidden="true" className="size-4" />
                    </span>
                    <h4 className="text-body-medium font-semibold text-text-primary">{st.title}</h4>
                  </div>
                  <p className="text-body-2-medium text-text-primary">{st.oneLine}</p>
                  <p className="text-caption-1-regular leading-relaxed text-text-prose">
                    <strong className="text-text-primary">Practical meaning:</strong> {st.practical}
                  </p>
                </div>
              )
            })}
          </div>
        </div>

        <div>
          <h3 className="mb-3 font-display text-caption-1-semibold uppercase tracking-[0.1em] text-status-amber-ink">
            Key Metrics &amp; Auditor Justification Parameters
          </h3>
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            {METRICS.map((item) => {
              const Icon = item.icon
              return (
                <div
                  key={item.title}
                  className="flex flex-col gap-2 rounded-xl border border-border-button-default bg-background-secondary-default p-4"
                >
                  <div className="flex items-center gap-2.5">
                    <span className={cx('inline-flex size-8 shrink-0 items-center justify-center rounded-lg border', item.color)}>
                      <Icon aria-hidden="true" className="size-4" />
                    </span>
                    <h4 className="text-body-medium font-semibold text-text-primary">{item.title}</h4>
                  </div>
                  <Chip variant="caption" color={item.badgeColor} className="w-fit font-mono">
                    {item.badge}
                  </Chip>
                  <p className="text-body-2-medium text-text-primary">{item.oneLine}</p>
                  <p className="text-caption-1-regular leading-relaxed text-text-prose">
                    <strong className="text-text-primary">Practical meaning:</strong> {item.practical}
                  </p>
                </div>
              )
            })}
          </div>
        </div>
      </ModalBody>

      <ModalFooter className="border-t border-separator-border px-6 pt-3">
        <Button variant="secondary" size="small" onClick={onClose}>
          Close Guide
        </Button>
      </ModalFooter>
    </Modal>
  )
}
