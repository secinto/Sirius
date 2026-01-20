import React from "react";
import { type Vulnerability } from "~/server/api/routers/host";
import DataTable from "~/components/VulnerabilityTableBasic";
import { SeverityBadge } from "~/components/SeverityBadge";
import type { ColumnDefinition } from "~/components/VulnerabilityTableBasic";
import { ConfidenceIndicator } from "~/components/vulnerability/ConfidenceIndicator";
import { BackportBadge } from "~/components/vulnerability/BackportIndicator";
import { FalsePositiveStatusBadge } from "~/components/vulnerability/FalsePositiveWorkflow";
import type { ConfidenceLevel, FalsePositiveStatus } from "~/types/vulnerabilityTypes";

// Extended vulnerability type with enhanced detection fields
interface EnhancedVulnerability extends Vulnerability {
  confidenceScore?: number;
  confidenceLevel?: ConfidenceLevel;
  backportDetected?: boolean;
  backportPatched?: boolean;
  falsePositiveStatus?: FalsePositiveStatus;
  versionMatchType?: string;
  detectedVersion?: string;
}

interface HostVulnerabilitiesProps {
  vulnerabilities: EnhancedVulnerability[];
  isLoading: boolean;
  showEnhancedFields?: boolean;
}

// Confidence level color mapping
const getConfidenceLevelColor = (level?: ConfidenceLevel): string => {
  const colors: Record<ConfidenceLevel, string> = {
    very_high: "text-green-600 dark:text-green-400",
    high: "text-emerald-600 dark:text-emerald-400",
    medium: "text-yellow-600 dark:text-yellow-400",
    low: "text-orange-600 dark:text-orange-400",
    very_low: "text-red-600 dark:text-red-400",
  };
  return level ? colors[level] : "text-gray-500";
};

// Compact confidence display for tables
const CompactConfidence: React.FC<{
  score?: number;
  level?: ConfidenceLevel;
}> = ({ score, level }) => {
  if (score === undefined) return <span className="text-gray-400">-</span>;

  const percentage = Math.round(score * 100);
  const colorClass = getConfidenceLevelColor(level);

  return (
    <div className="flex items-center gap-1">
      <div className="h-1.5 w-12 rounded-full bg-gray-200 dark:bg-gray-700">
        <div
          className={`h-1.5 rounded-full ${
            percentage >= 70
              ? "bg-green-500"
              : percentage >= 50
                ? "bg-yellow-500"
                : "bg-red-500"
          }`}
          style={{ width: `${percentage}%` }}
        />
      </div>
      <span className={`text-xs font-medium ${colorClass}`}>{percentage}%</span>
    </div>
  );
};

// Detection quality indicator
const DetectionQualityBadge: React.FC<{
  versionMatchType?: string;
}> = ({ versionMatchType }) => {
  if (!versionMatchType) return null;

  const badges: Record<string, { label: string; className: string }> = {
    exact: {
      label: "Exact",
      className: "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400",
    },
    range: {
      label: "Range",
      className: "bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-400",
    },
    partial: {
      label: "Partial",
      className: "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400",
    },
    unknown: {
      label: "Unknown",
      className: "bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-400",
    },
  };

  const badge = badges[versionMatchType] || badges.unknown;

  return (
    <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${badge.className}`}>
      {badge.label}
    </span>
  );
};

export const HostVulnerabilities: React.FC<HostVulnerabilitiesProps> = ({
  vulnerabilities,
  isLoading,
  showEnhancedFields = true,
}) => {
  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <div className="h-8 w-8 animate-spin rounded-full border-b-2 border-t-2 border-violet-500"></div>
        <span className="ml-2">Loading vulnerabilities...</span>
      </div>
    );
  }

  if (vulnerabilities.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-lg border border-gray-200 p-8 text-center dark:border-gray-700">
        <div className="mb-4 rounded-full bg-green-100 p-3 dark:bg-green-900/20">
          <svg
            className="h-6 w-6 text-green-600 dark:text-green-400"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M5 13l4 4L19 7"
            />
          </svg>
        </div>
        <h3 className="mb-2 text-lg font-medium">No vulnerabilities found</h3>
        <p className="text-sm text-gray-500">
          This host appears to be secure. Continue regular scanning to monitor
          for new vulnerabilities.
        </p>
      </div>
    );
  }

  // Base columns for the vulnerability table
  const baseColumns: ColumnDefinition<EnhancedVulnerability>[] = [
    {
      header: "CVE ID",
      render: (vuln) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-sm">{vuln.cve}</span>
          {vuln.backportDetected && (
            <BackportBadge
              backportDetected={vuln.backportDetected}
              isPatched={vuln.backportPatched}
            />
          )}
        </div>
      ),
    },
    {
      header: "Description",
      render: (vuln) => (
        <div className="max-w-md">
          <p className="line-clamp-2 text-sm">{vuln.description}</p>
          {vuln.detectedVersion && (
            <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
              Detected: <code className="font-mono">{vuln.detectedVersion}</code>
            </p>
          )}
        </div>
      ),
    },
    {
      header: "Severity",
      render: (vuln) => <SeverityBadge severity={vuln.severity || "unknown"} />,
    },
    {
      header: "Risk Score",
      render: (vuln) => <span>{vuln.riskScore?.toFixed(1) || "N/A"}</span>,
    },
  ];

  // Enhanced columns (only shown if showEnhancedFields is true)
  const enhancedColumns: ColumnDefinition<EnhancedVulnerability>[] = showEnhancedFields
    ? [
        {
          header: "Confidence",
          render: (vuln) => (
            <CompactConfidence
              score={vuln.confidenceScore}
              level={vuln.confidenceLevel}
            />
          ),
        },
        {
          header: "Match",
          render: (vuln) => (
            <DetectionQualityBadge versionMatchType={vuln.versionMatchType} />
          ),
        },
        {
          header: "Status",
          render: (vuln) =>
            vuln.falsePositiveStatus ? (
              <FalsePositiveStatusBadge status={vuln.falsePositiveStatus} size="sm" />
            ) : (
              <span className="text-xs text-gray-400">-</span>
            ),
        },
      ]
    : [];

  const vulnerabilityColumns = [...baseColumns, ...enhancedColumns];

  // Calculate summary statistics
  const stats = {
    total: vulnerabilities.length,
    highConfidence: vulnerabilities.filter((v) => (v.confidenceScore || 0) >= 0.7).length,
    backportsDetected: vulnerabilities.filter((v) => v.backportDetected).length,
    falsePositives: vulnerabilities.filter((v) => v.falsePositiveStatus === "false_positive").length,
  };

  return (
    <div>
      {/* Summary stats (if enhanced fields are shown) */}
      {showEnhancedFields && (
        <div className="mb-4 grid grid-cols-4 gap-4">
          <div className="rounded-lg border border-gray-200 bg-white p-3 dark:border-gray-700 dark:bg-gray-800">
            <div className="text-2xl font-bold text-gray-900 dark:text-white">
              {stats.total}
            </div>
            <div className="text-xs text-gray-500 dark:text-gray-400">
              Total Vulnerabilities
            </div>
          </div>
          <div className="rounded-lg border border-gray-200 bg-white p-3 dark:border-gray-700 dark:bg-gray-800">
            <div className="text-2xl font-bold text-green-600 dark:text-green-400">
              {stats.highConfidence}
            </div>
            <div className="text-xs text-gray-500 dark:text-gray-400">
              High Confidence
            </div>
          </div>
          <div className="rounded-lg border border-gray-200 bg-white p-3 dark:border-gray-700 dark:bg-gray-800">
            <div className="text-2xl font-bold text-yellow-600 dark:text-yellow-400">
              {stats.backportsDetected}
            </div>
            <div className="text-xs text-gray-500 dark:text-gray-400">
              Backports Detected
            </div>
          </div>
          <div className="rounded-lg border border-gray-200 bg-white p-3 dark:border-gray-700 dark:bg-gray-800">
            <div className="text-2xl font-bold text-blue-600 dark:text-blue-400">
              {stats.falsePositives}
            </div>
            <div className="text-xs text-gray-500 dark:text-gray-400">
              False Positives
            </div>
          </div>
        </div>
      )}

      <DataTable
        title="Host Vulnerabilities"
        data={vulnerabilities}
        columns={vulnerabilityColumns}
      />
    </div>
  );
};

export default HostVulnerabilities;
