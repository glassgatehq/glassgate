export const GLASSGATE_VERSION = '0.4.0';

export interface GlassgateBuildInfo {
  version: string;
  commitSha: string | null;
  displayVersion: string;
}

export function getGlassgateBuildInfo(): GlassgateBuildInfo {
  const env = typeof process !== 'undefined' && process.env ? process.env : undefined;
  const rawVersion = env?.GLASSGATE_VERSION?.trim();
  const version = rawVersion && rawVersion.length > 0 ? rawVersion.replace(/^v/i, '') : GLASSGATE_VERSION;
  const rawSha = (env?.GLASSGATE_COMMIT_SHA ?? env?.GIT_COMMIT_SHA ?? '').trim();
  const commitSha = rawSha.length > 0 ? rawSha.slice(0, 7) : null;
  const displayVersion = commitSha ? `v${version} (${commitSha})` : `v${version}`;
  return {
    version,
    commitSha,
    displayVersion,
  };
}
