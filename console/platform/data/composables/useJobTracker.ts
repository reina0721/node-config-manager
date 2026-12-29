import type { components } from '~/sdk'
import { computed, ref } from 'vue'
import { useApiClient } from './useApiClient.ts'

type ApiSchemas = components['schemas']
export type JobStatus = ApiSchemas['JobStatusResponse']

const activeJobs = ref<JobStatus[]>([])

export function useJobTracker() {
  const client = useApiClient()

  const runningJobs = computed(() => activeJobs.value.filter(j => j.finished == null))

  async function pollJob(jobId: string, intervalMs = 1200, maxAttempts = 120): Promise<JobStatus> {
    let last: JobStatus | null = null
    for (let i = 0; i < maxAttempts; i++) {
      const status = await client.get<JobStatus>(`/jobs/${encodeURIComponent(jobId)}`, { noDedup: true })
      last = status
      const idx = activeJobs.value.findIndex(j => j.id === status.id)
      if (idx === -1) activeJobs.value.unshift(status)
      else activeJobs.value[idx] = status
      if (status.finished != null) {
        return status
      }
      await new Promise(resolve => setTimeout(resolve, intervalMs))
    }
    if (last) return last
    throw new Error(`Job ${jobId} polling timed out`)
  }

  function dismissJob(id: string) {
    activeJobs.value = activeJobs.value.filter(j => j.id !== id)
  }

  return {
    jobs: computed(() => activeJobs.value),
    runningJobs,
    pollJob,
    dismissJob,
  }
}
