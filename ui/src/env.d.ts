// Side-effect stylesheet imports are bundled by Vite; no runtime value is exported.
declare module "*.css";

interface TauriInternals {
  invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  transformCallback<T = unknown>(callback: (payload: T) => void, once?: boolean): number;
}

interface Window {
  __TAURI_INTERNALS__?: TauriInternals;
}
