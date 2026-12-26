/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_APP_VERSION?: string
  readonly VITE_RELEASE_URL?: string
  readonly VITE_GATEWAY_MODE?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
