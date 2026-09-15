import React, { useState } from 'react';
import {
  BookOpen,
  PhoneCall,
  ShieldCheck,
  CreditCard,
  Globe,
  ExternalLink,
  CheckCircle2,
} from 'lucide-react';
import { TranslationDictionary } from '../../i18n/translations';

interface SafetyHubViewProps {
  t: TranslationDictionary;
}

interface RegionContact {
  id: string;
  country: string;
  flag: string;
  emergencyNumber?: string;
  emergencyLabel?: string;
  primaryAgency: string;
  portalUrl: string;
  portalName: string;
  additionalInfo: string;
}

const VERIFIED_OFFICIAL_CONTACTS: RegionContact[] = [
  {
    id: 'in',
    country: 'India',
    flag: '🇮🇳',
    emergencyNumber: '1930',
    emergencyLabel: 'Citizen Financial Cyber Fraud Helpline (1930)',
    primaryAgency: 'Indian Cyber Crime Coordination Centre (I4C), Ministry of Home Affairs',
    portalUrl: 'https://cybercrime.gov.in',
    portalName: 'cybercrime.gov.in (National Cyber Crime Reporting Portal)',
    additionalInfo:
      'For reporting suspicious SMS/WhatsApp communications, use the Department of Telecommunications Chakshu portal at sancharsaathi.gov.in. For unauthorized banking debit, report to your bank and call 1930 within the golden hour.',
  },
  {
    id: 'us',
    country: 'United States',
    flag: '🇺🇸',
    emergencyNumber: '1-877-382-4357',
    emergencyLabel: 'FTC Consumer Fraud Helpline (1-877-FTC-HELP)',
    primaryAgency: 'Federal Trade Commission (FTC) & FBI Internet Crime Complaint Center (IC3)',
    portalUrl: 'https://reportfraud.ftc.gov',
    portalName: 'reportfraud.ftc.gov & ic3.gov',
    additionalInfo:
      'Report identity theft and create a recovery plan at identitytheft.gov. Forward suspicious phishing emails to report@phishing.gov.',
  },
  {
    id: 'uk',
    country: 'United Kingdom',
    flag: '🇬🇧',
    emergencyNumber: '0300 123 2040',
    emergencyLabel: 'Action Fraud National Helpline (0300 123 2040)',
    primaryAgency: 'City of London Police / National Fraud Intelligence Bureau',
    portalUrl: 'https://www.actionfraud.police.uk',
    portalName: 'actionfraud.police.uk',
    additionalInfo:
      'Forward suspicious text messages to 7726 (free of charge). Forward phishing emails to report@phishing.gov.uk (National Cyber Security Centre).',
  },
  {
    id: 'sg',
    country: 'Singapore',
    flag: '🇸🇬',
    emergencyNumber: '1799',
    emergencyLabel: 'National Anti-Scam Helpline (1799)',
    primaryAgency: 'Singapore Police Force & National Crime Prevention Council (NCPC)',
    portalUrl: 'https://www.scamshield.gov.sg',
    portalName: 'scamshield.gov.sg & police.gov.sg/iwitness',
    additionalInfo:
      'Download the official ScamShield app for on-device SMS filtering and scam call blocking. File official police reports at police.gov.sg/e-services.',
  },
  {
    id: 'au',
    country: 'Australia',
    flag: '🇦🇺',
    primaryAgency: 'National Anti-Scam Centre (ACCC) & Australian Cyber Security Centre (ACSC)',
    portalUrl: 'https://www.scamwatch.gov.au',
    portalName: 'scamwatch.gov.au & cyber.gov.au/report',
    additionalInfo:
      'Report cyber attacks, compromised identities, and unauthorized bank access directly to ReportCyber at cyber.gov.au/report.',
  },
];

export const SafetyHubView: React.FC<SafetyHubViewProps> = ({ t }) => {
  const [selectedRegionId, setSelectedRegionId] = useState('in');

  const activeRegion =
    VERIFIED_OFFICIAL_CONTACTS.find((c) => c.id === selectedRegionId) ||
    VERIFIED_OFFICIAL_CONTACTS[0];

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 1. Header */}
      <div>
        <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white flex items-center">
          <BookOpen className="w-6 h-6 mr-2 text-brand-500" />
          {t.safetyHubTitle}
        </h1>
        <p className="text-xs sm:text-sm text-slate-500 dark:text-slate-400 mt-1">
          {t.safetyHubSubtitle}
        </p>
      </div>

      {/* 2. Official Regional Cybercrime Directory */}
      <div className="rounded-3xl p-6 bg-gradient-to-br from-rose-600 via-rose-700 to-red-900 text-white shadow-xl shadow-rose-600/20 border border-rose-500/30 relative overflow-hidden space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="inline-flex items-center space-x-1.5 px-3 py-1 rounded-full bg-white/20 backdrop-blur-sm text-xs font-extrabold tracking-wide uppercase">
            <PhoneCall className="w-3.5 h-3.5 animate-pulse" />
            <span>Official Government Helplines & Portals</span>
          </div>

          {/* Region Tabs */}
          <div className="flex items-center space-x-1 bg-black/30 backdrop-blur-md p-1 rounded-2xl overflow-x-auto scrollbar-none">
            {VERIFIED_OFFICIAL_CONTACTS.map((r) => (
              <button
                key={r.id}
                onClick={() => setSelectedRegionId(r.id)}
                className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all whitespace-nowrap flex items-center space-x-1 ${
                  selectedRegionId === r.id
                    ? 'bg-white text-rose-900 shadow-md'
                    : 'text-white/80 hover:text-white hover:bg-white/10'
                }`}
              >
                <span>{r.flag}</span>
                <span>{r.country}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-2">
          <h2 className="text-xl sm:text-2xl font-black tracking-tight flex items-center">
            <span className="mr-2">{activeRegion.flag}</span>
            <span>{activeRegion.emergencyLabel || `${activeRegion.country} Cyber Reporting`}</span>
          </h2>

          <p className="text-xs sm:text-sm text-rose-100 max-w-2xl leading-relaxed">
            {activeRegion.additionalInfo}
          </p>

          <div className="text-[11px] text-rose-200 font-medium">
            Authorized Authority: {activeRegion.primaryAgency}
          </div>
        </div>

        <div className="pt-2 flex flex-wrap gap-3">
          {activeRegion.emergencyNumber && (
            <a
              href={`tel:${activeRegion.emergencyNumber.replace(/[^0-9]/g, '')}`}
              className="inline-flex items-center space-x-2 px-5 py-2.5 rounded-xl bg-white text-rose-700 font-bold text-xs sm:text-sm shadow-md hover:bg-rose-50 transition-all active:scale-95"
            >
              <PhoneCall className="w-4 h-4" />
              <span>Call {activeRegion.emergencyNumber}</span>
            </a>
          )}

          <a
            href={activeRegion.portalUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl bg-rose-950/60 hover:bg-rose-950 text-white font-semibold text-xs sm:text-sm border border-rose-400/40 transition-all"
          >
            <span>Visit {activeRegion.portalName}</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {/* 3. Three Golden Rules of Scam Defense */}
      <div className="glass-card rounded-3xl p-6 sm:p-8 border border-slate-200 dark:border-dark-border space-y-5">
        <h2 className="text-base sm:text-lg font-bold text-slate-900 dark:text-white flex items-center">
          <ShieldCheck className="w-5 h-5 mr-2 text-emerald-500" />
          {t.generalRulesTitle}
        </h2>

        <div className="space-y-4">
          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <h3 className="font-bold text-sm text-rose-600 dark:text-rose-400">
              {t.goldenRule1Title}
            </h3>
            <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
              {t.goldenRule1Desc}
            </p>
          </div>

          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <h3 className="font-bold text-sm text-amber-600 dark:text-amber-400">
              {t.goldenRule2Title}
            </h3>
            <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
              {t.goldenRule2Desc}
            </p>
          </div>

          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <h3 className="font-bold text-sm text-blue-600 dark:text-blue-400">
              {t.goldenRule3Title}
            </h3>
            <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
              {t.goldenRule3Desc}
            </p>
          </div>
        </div>
      </div>

      {/* 4. Common Attack Playbooks & Red Flags */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {/* UPI & Payment Fraud */}
        <div className="glass-card rounded-3xl p-6 border border-slate-200 dark:border-dark-border space-y-3">
          <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
            <CreditCard className="w-4 h-4 text-amber-500" />
            <span>{t.upiSafetyGuideTitle}</span>
          </div>

          <ul className="space-y-2.5 text-xs sm:text-sm text-slate-600 dark:text-slate-300">
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Reverse Collect Scam:</strong> Scammers send payment requests on Google Pay/PhonePe pretending you will receive cashback. Entering your PIN transfers money out.
              </span>
            </li>
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Fake Support Handles:</strong> Handles like `refund-nodal@okhdfc` are individual accounts, not official bank servers.
              </span>
            </li>
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Advance Token / Delivery Fraud:</strong> Never pay shipping or token amounts to unverified sellers claiming goods will be dispatched upon token payment.
              </span>
            </li>
          </ul>
        </div>

        {/* Phishing & Link Safety */}
        <div className="glass-card rounded-3xl p-6 border border-slate-200 dark:border-dark-border space-y-3">
          <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
            <Globe className="w-4 h-4 text-blue-500" />
            <span>{t.phishingGuideTitle}</span>
          </div>

          <ul className="space-y-2.5 text-xs sm:text-sm text-slate-600 dark:text-slate-300">
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Lookalike Domains:</strong> Inspect the host domain carefully (e.g. `sbi-yono.net-update.com` belongs to `net-update.com`, NOT SBI).
              </span>
            </li>
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Dangerous APK Downloads:</strong> Never install `.apk` files or remote access apps sent via chat. Only install from official app stores.
              </span>
            </li>
            <li className="flex items-start space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Shortened / Masked URLs:</strong> Exercise extreme caution with shortened links (bit.ly, tinyurl) claiming urgent bank or utility updates.
              </span>
            </li>
          </ul>
        </div>
      </div>
    </div>
  );
};
