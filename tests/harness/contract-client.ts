import {
  API_CONTRACTS,
  interpolateContractPath,
  validateContractResponse,
  type ApiContractKey,
  type ContractParams,
  type ContractQuery,
  type ContractRequestBody,
  type ContractResponse,
} from '@glassgate/contracts';

export interface ContractCallOptions<K extends ApiContractKey> {
  params?: ContractParams<K> extends undefined ? undefined : ContractParams<K>;
  query?: ContractQuery<K> extends undefined ? undefined : ContractQuery<K>;
  body?: ContractRequestBody<K> extends undefined ? undefined : ContractRequestBody<K>;
  rawBody?: unknown;
  headers?: Record<string, string>;
  token?: string;
  validateRequest?: boolean;
  validateResponse?: boolean;
}

export interface ContractCallResult<K extends ApiContractKey> {
  status: number;
  headers: Headers;
  data: ContractResponse<K>;
  rawText: string;
}

export interface ContractClient {
  baseUrl: string;
  withToken(token: string): ContractClient;
  call<K extends ApiContractKey>(
    key: K,
    options?: ContractCallOptions<K>,
  ): Promise<ContractCallResult<K>>;
  rawFetch(
    path: string,
    init?: RequestInit & { token?: string },
  ): Promise<{ status: number; headers: Headers; data: unknown; rawText: string }>;
}

export function createContractClient(
  baseUrl: string,
  defaultToken?: string,
): ContractClient {
  return {
    baseUrl,
    withToken(token: string) {
      return createContractClient(baseUrl, token);
    },
    async call<K extends ApiContractKey>(
      key: K,
      options: ContractCallOptions<K> = {},
    ): Promise<ContractCallResult<K>> {
      const contract = API_CONTRACTS[key];
      const params = options.params as Record<string, string> | undefined;
      const query = options.query as Record<string, string | number | boolean | undefined> | undefined;
      const path = interpolateContractPath(contract.path, params, query);

      let payloadToSend: unknown = options.rawBody !== undefined ? options.rawBody : options.body;
      if (
        options.rawBody === undefined &&
        options.validateRequest !== false &&
        'body' in contract &&
        contract.body &&
        options.body !== undefined
      ) {
        payloadToSend = contract.body.parse(options.body);
      }

      const headers: Record<string, string> = {
        ...options.headers,
      };
      const authToken = options.token ?? defaultToken;
      if (authToken) {
        headers.Authorization = `Bearer ${authToken}`;
      }
      if (payloadToSend !== undefined && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }

      const res = await fetch(`${baseUrl}${path}`, {
        method: contract.method,
        headers,
        body: payloadToSend !== undefined ? JSON.stringify(payloadToSend) : undefined,
      });

      const rawText = await res.text();
      let parsedBody: unknown = {};
      if (rawText.trim().length > 0) {
        try {
          parsedBody = JSON.parse(rawText);
        } catch {
          parsedBody = rawText;
        }
      }

      if (options.validateResponse !== false) {
        const validation = validateContractResponse(key, res.status, parsedBody);
        if (!validation.ok) {
          throw new Error(`${validation.error}\nBody: ${rawText.slice(0, 500)}`);
        }
        return {
          status: res.status,
          headers: res.headers,
          data: validation.data as ContractResponse<K>,
          rawText,
        };
      }

      return {
        status: res.status,
        headers: res.headers,
        data: parsedBody as ContractResponse<K>,
        rawText,
      };
    },

    async rawFetch(
      path: string,
      init: RequestInit & { token?: string } = {},
    ): Promise<{ status: number; headers: Headers; data: unknown; rawText: string }> {
      const { token, headers: initHeaders, ...rest } = init;
      const headers = new Headers(initHeaders);
      const authToken = token ?? defaultToken;
      if (authToken && !headers.has('Authorization')) {
        headers.set('Authorization', `Bearer ${authToken}`);
      }
      if (rest.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(`${baseUrl}${path}`, { ...rest, headers });
      const rawText = await res.text();
      let data: unknown = {};
      if (rawText.trim().length > 0) {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = rawText;
        }
      }
      return { status: res.status, headers: res.headers, data, rawText };
    },
  };
}
