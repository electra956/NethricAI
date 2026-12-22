const TOKEN_KEY = "secassess_token";

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(path, {
    ...options,
    headers,
    credentials: "include",
  });
  const text = await resp.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!resp.ok) {
    const errObj = json.error as { code?: string; message?: string } | undefined;
    throw new ApiError(
      resp.status,
      errObj?.code ?? `http_${resp.status}`,
      errObj?.message ?? `Request failed (${resp.status})`,
    );
  }
  return json as T;
}
