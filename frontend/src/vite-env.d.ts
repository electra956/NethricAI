/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Development-only login prefill; set in frontend/.env.development.local. */
  readonly VITE_DEV_LOGIN_EMAIL?: string;
  readonly VITE_DEV_LOGIN_PASSWORD?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
