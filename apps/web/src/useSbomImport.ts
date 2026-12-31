import { shallowRef } from 'vue'
import { useSession } from './session'

export function useSbomImport(serviceId: number) {
  const session = useSession()
  const pendingJob = shallowRef<number>()
  let key = crypto.randomUUID()

  function reset() {
    pendingJob.value = undefined
    key = crypto.randomUUID()
  }

  async function submit(data: () => FormData, checking: (id: number) => void) {
    // A lost POST response needs the same key. After acceptance retry only GET.
    if (pendingJob.value === undefined) {
      const accepted = await session.start('services/' + serviceId + '/sboms', key, data())
      pendingJob.value = accepted.jobId
    }
    checking(pendingJob.value)
    const job = await session.finished(pendingJob.value)
    reset()
    return job
  }
  return { pendingJob, submit, reset }
}
