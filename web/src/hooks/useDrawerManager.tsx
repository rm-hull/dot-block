import {
  type PropsWithChildren,
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
} from "react";

interface ActiveDrawer {
  id: string;
  close: () => void;
}

interface DrawerManager {
  register: (id: string, close: () => void) => void;
  unregister: (id: string) => void;
  closeActive: () => void;
}

const DrawerManagerContext = createContext<DrawerManager | null>(null);

export function DrawerManagerProvider({ children }: PropsWithChildren) {
  const activeDrawer = useRef<ActiveDrawer | null>(null);

  const register = useCallback((id: string, close: () => void) => {
    activeDrawer.current = { id, close };
  }, []);

  const unregister = useCallback((id: string) => {
    if (activeDrawer.current?.id === id) {
      activeDrawer.current = null;
    }
  }, []);

  const closeActive = useCallback(() => {
    activeDrawer.current?.close();
  }, []);

  const manager = useMemo(
    () => ({ register, unregister, closeActive }),
    [register, unregister, closeActive]
  );

  return <DrawerManagerContext.Provider value={manager}>{children}</DrawerManagerContext.Provider>;
}

export function useDrawerManager() {
  return useContext(DrawerManagerContext);
}
