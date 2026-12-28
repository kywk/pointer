import { shallowRef } from 'vue'

export type ConfirmOptions = {
  title?: string
  message: string
  confirmText?: string
  cancelText?: string
  danger?: boolean
}

type Pending = ConfirmOptions & {
  resolve: (accepted: boolean) => void
}

export const activeConfirm = shallowRef<Pending | null>(null)
let mounted = false

export function registerConfirmHost(isMounted: boolean) {
  mounted = isMounted
  if (!isMounted && activeConfirm.value) {
    activeConfirm.value.resolve(false)
    activeConfirm.value = null
  }
}

export function confirmAction(input: string | ConfirmOptions): Promise<boolean> {
  const opts: ConfirmOptions = typeof input === 'string' ? { message: input } : input
  if (!mounted) {
    return Promise.resolve(typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(opts.message) : false)
  }
  if (activeConfirm.value) {
    activeConfirm.value.resolve(false)
    activeConfirm.value = null
  }
  return new Promise<boolean>(resolve => {
    activeConfirm.value = { ...opts, resolve }
  })
}

export function settleConfirm(accepted: boolean) {
  const current = activeConfirm.value
  activeConfirm.value = null
  current?.resolve(accepted)
}
