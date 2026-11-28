import { useDrawerManager } from "./useDrawerManager";

export function useCloseActiveDrawer() {
  const manager = useDrawerManager();
  if (!manager) {
    throw new Error("useCloseActiveDrawer must be used within DrawerManagerProvider");
  }
  return manager.closeActive;
}
