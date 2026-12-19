import { useEffect, useId, useRef, useState } from "react"
import type { ReactNode } from "react"
import { Check, Copy, X } from "lucide-react"
import { useHub } from "../services/hub"

export function Heading({title, detail, children}: {title: string; detail: string; children?: ReactNode}) {
  return <header><div><h1>{title}</h1><p>{detail}</p></div>{children}</header>
}

export function State({tone, children}: {tone: "good"|"bad"|"warn"|"off"; children: ReactNode}) {
  return <span className={"state " + tone}>{children}</span>
}

export function Empty({title, children}: {title: string; children: ReactNode}) {
  return <div className="empty"><h3>{title}</h3><p>{children}</p></div>
}

export function Modal({title, close, children}: {title: string; close: () => void; children: ReactNode}) {
  const {busy, error, clear} = useHub()
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    d.querySelector<HTMLElement>("[data-focus]")?.focus()
    return () => d.close()
  }, [])
  function cancel() {
    if (!busy) {
      clear()
      close()
    }
  }
  return <dialog ref={ref} aria-labelledby={id} onCancel={e => { e.preventDefault(); cancel() }}>
    <div className="split"><h2 id={id}>{title}</h2>
      <button className="plain" aria-label="Close" disabled={busy} onClick={cancel}><X/></button>
    </div>
    {children}
    {error && <p className="alert" role="alert">{error}</p>}
  </dialog>
}

export function Submit({label, danger = false, disabled = false}: {label: string; danger?: boolean; disabled?: boolean}) {
  const {busy} = useHub()
  return <footer><button className={danger ? "danger" : "primary"} disabled={disabled || busy}>
    {busy ? "Working…" : label}
  </button></footer>
}

export function Confirm({title, children, label, close, action}: {
  title: string; children: ReactNode; label: string; close: () => void; action: () => Promise<unknown>
}) {
  const {run} = useHub()
  return <Modal title={title} close={close}><form onSubmit={async e => {
    e.preventDefault()
    if (await run(action)) close()
  }}>
    <div>{children}</div>
    <Submit label={label} danger/>
  </form></Modal>
}

export function CopyValue({value, label, secret = false}: {value: string; label: string; secret?: boolean}) {
  const [result, set] = useState("")
  useEffect(() => {
    if (!result) return
    const timer = setTimeout(() => set(""), 2000)
    return () => clearTimeout(timer)
  }, [result])
  return <div className="copy">
    <code>{secret ? "••••••••••••••••" : value}</code>
    <button className="plain" title={"Copy " + label} aria-label={"Copy " + label} onClick={async () => {
      try {await navigator.clipboard.writeText(value); set("Copied")}
      catch {set("Copy failed")}
    }} type="button">
      {result === "Copied" ? <Check/> : <Copy/>}<span role="status">{result}</span>
    </button>
  </div>
}
