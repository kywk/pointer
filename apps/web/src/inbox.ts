import { defineStore } from 'pinia'
import { shallowRef } from 'vue'
import { useSession } from './session'
import { titleOf, type Notice } from './notification'

// The unread count of the signed-in person and the popups of this browser.
export const useInbox = defineStore('inbox', () => {
  const session = useSession()
  const supported = 'Notification' in window
  const permission = shallowRef(supported ? Notification.permission : 'denied')
  const unread = shallowRef(0)

  async function refresh() {
    const status = await session.api<{ unread: number; popups: number }>('notifications/status')
    unread.value = status.unread
    // Without permission, nothing is taken and everything stays in the center.
    if (supported) permission.value = Notification.permission
    if (status.popups && permission.value === 'granted') await show()
  }
  async function show() {
    // The server hands out each popup once, whichever tab asks first.
    const { items } = await session.api<{ items: Notice[] }>('notifications/popups', 'POST', {})
    for (const item of items) {
      try {
        const popup = new Notification('Pointer', { body: titleOf(item), tag: 'pointer-' + item.id })
        popup.onclick = () => {
          window.focus()
          location.assign('/notifications/' + item.id)
        }
      } catch { /* Some mobile browsers refuse. The center still has it. */ }
    }
  }
  async function enable() {
    if (!supported) return
    permission.value = await Notification.requestPermission()
    await refresh()
  }
  return { supported, permission, unread, refresh, enable }
})
