import { computed, ref } from 'vue'

export interface FleetPeerOption {
  readonly id: string
  readonly label: string
  readonly hostname?: string
}

const activePeerId = ref<string>('local')
const peers = ref<FleetPeerOption[]>([{ id: 'local', label: 'Local Node' }])

export function getActivePeerId(): string {
  return activePeerId.value
}

export function useFleetContext() {
  const currentPeer = computed(() => activePeerId.value)
  const peerOptions = computed(() => peers.value)

  function setActivePeer(id: string) {
    activePeerId.value = id || 'local'
  }

  function registerPeers(list: readonly FleetPeerOption[]) {
    peers.value = [{ id: 'local', label: 'Local Node' }, ...list.filter(p => p.id !== 'local')]
    if (!peers.value.some(p => p.id === activePeerId.value)) {
      activePeerId.value = 'local'
    }
  }

  return {
    currentPeer,
    peerOptions,
    setActivePeer,
    registerPeers,
  }
}
