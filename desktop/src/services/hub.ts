import { invoke, isTauri } from "@tauri-apps/api/core"
import { createContext, useContext } from "react"
import type { Host } from "../types"

type Method = "GET" | "PATCH" | "PUT" | "DELETE" | "POST"
export function request<T = unknown>(route: string, method: Method = "GET", body?: unknown) {
  return invoke<T>("request", {method, path: "/api/v1/" + route, body})
}

export function service(action: "start" | "stop" | "restart" | "configure", args?: Record<string, unknown>) {
  return invoke<Host>(action + "_service", args)
}

export function readHost() {
  if (!isTauri()) throw new Error("Open Local AI Bridge in its Windows app to connect.")
  return invoke<Host>("service_status")
}

export function message(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

export type Run = (operation: () => Promise<unknown>, success?: string) => Promise<boolean>

export const Hub = createContext<{run: Run; busy: boolean; error: string; clear: () => void} | null>(null)
export function useHub() {
  const hub = useContext(Hub)
  if (!hub) throw new Error("Missing dashboard context")
  return hub
}

export function when(date: string | null) {
  return date ? new Date(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(date) ? date.replace(" ", "T") + "Z" : date).toLocaleString(undefined, {dateStyle:"medium", timeStyle:"short"}) : "Never"
}

