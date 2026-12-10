export interface ToolMetricSample {
  toolName: string;
  gatewayId?: string;
  status: 'success' | 'error' | 'blocked';
  latencyMs: number;
  timestamp: number;
}

export interface ToolMetricSummary {
  toolName: string;
  gatewayId?: string;
  totalCalls: number;
  successCount: number;
  errorCount: number;
  blockedCount: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  lastCalledAt: string | null;
}

const MAX_LATENCY_SAMPLES = 200;

export class ToolMetricsRegistry {
  private readonly buckets = new Map<
    string,
    {
      toolName: string;
      gatewayId?: string;
      totalCalls: number;
      successCount: number;
      errorCount: number;
      blockedCount: number;
      latencies: number[];
      lastCalledAt: number | null;
    }
  >();

  record(sample: ToolMetricSample): void {
    const key = sample.gatewayId ? `${sample.gatewayId}:${sample.toolName}` : sample.toolName;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = {
        toolName: sample.toolName,
        gatewayId: sample.gatewayId,
        totalCalls: 0,
        successCount: 0,
        errorCount: 0,
        blockedCount: 0,
        latencies: [],
        lastCalledAt: null,
      };
      this.buckets.set(key, bucket);
    }

    bucket.totalCalls += 1;
    if (sample.status === 'success') bucket.successCount += 1;
    else if (sample.status === 'error') bucket.errorCount += 1;
    else if (sample.status === 'blocked') bucket.blockedCount += 1;

    bucket.latencies.push(Math.max(0, sample.latencyMs));
    if (bucket.latencies.length > MAX_LATENCY_SAMPLES) {
      bucket.latencies.shift();
    }
    bucket.lastCalledAt = sample.timestamp;
  }

  getSummary(): ToolMetricSummary[] {
    const results: ToolMetricSummary[] = [];
    for (const bucket of this.buckets.values()) {
      const sorted = [...bucket.latencies].sort((a, b) => a - b);
      const avg =
        sorted.length > 0
          ? Math.round((sorted.reduce((sum, v) => sum + v, 0) / sorted.length) * 100) / 100
          : 0;
      const p95Index = sorted.length > 0 ? Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95)) : 0;
      const p95 = sorted.length > 0 ? sorted[p95Index]! : 0;

      results.push({
        toolName: bucket.toolName,
        gatewayId: bucket.gatewayId,
        totalCalls: bucket.totalCalls,
        successCount: bucket.successCount,
        errorCount: bucket.errorCount,
        blockedCount: bucket.blockedCount,
        avgLatencyMs: avg,
        p95LatencyMs: p95,
        lastCalledAt: bucket.lastCalledAt ? new Date(bucket.lastCalledAt).toISOString() : null,
      });
    }
    return results.sort((a, b) => b.totalCalls - a.totalCalls);
  }

  reset(): void {
    this.buckets.clear();
  }
}

export const globalToolMetrics = new ToolMetricsRegistry();
