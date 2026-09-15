import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert, HelpCircle } from 'lucide-react';
import { RiskLevel } from '../../types';

interface RiskBadgeProps {
  level: RiskLevel;
  size?: 'sm' | 'md' | 'lg';
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({ level, size = 'md' }) => {
  const config = {
    'Low risk': {
      label: 'Low Risk',
      icon: ShieldCheck,
      badgeClass: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/40',
      dotClass: 'bg-emerald-500',
    },
    Suspicious: {
      label: 'Suspicious',
      icon: AlertTriangle,
      badgeClass: 'bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/40',
      dotClass: 'bg-amber-500',
    },
    'High risk': {
      label: 'High Risk Threat',
      icon: ShieldAlert,
      badgeClass: 'bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/40',
      dotClass: 'bg-rose-500',
    },
    'Unable to assess': {
      label: 'Unable to Assess',
      icon: HelpCircle,
      badgeClass: 'bg-slate-500/15 text-slate-700 dark:text-slate-400 border-slate-500/40',
      dotClass: 'bg-slate-500',
    },
  }[level] || {
    label: level,
    icon: HelpCircle,
    badgeClass: 'bg-slate-500/15 text-slate-700 dark:text-slate-400 border-slate-500/40',
    dotClass: 'bg-slate-500',
  };

  const Icon = config.icon;

  const sizeClasses = {
    sm: 'px-2 py-0.5 text-xs font-semibold',
    md: 'px-3 py-1 text-sm font-bold',
    lg: 'px-4 py-2 text-base font-extrabold',
  }[size];

  const iconSizes = {
    sm: 'w-3.5 h-3.5 mr-1',
    md: 'w-4 h-4 mr-1.5',
    lg: 'w-5 h-5 mr-2',
  }[size];

  return (
    <span
      className={`inline-flex items-center rounded-full border ${config.badgeClass} ${sizeClasses} shadow-sm transition-all`}
    >
      <Icon className={`${iconSizes} stroke-[2.2]`} />
      <span>{config.label}</span>
    </span>
  );
};
