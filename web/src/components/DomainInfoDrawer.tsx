import { type PropsWithChildren, useCallback, useEffect, useId, useState } from "react";
import { Button, CloseButton, Drawer, Portal, Tabs } from "@chakra-ui/react";
import { useAddCustomDomains } from "@/hooks/useCustomDomains";
import { useDrawerManager } from "@/hooks/useDrawerManager";
import { DnsResult } from "./DnsResult";
import { DomainAnalysis } from "./DomainAnalysis";
import { UrlScan } from "./UrlScan";

interface DomainInfoDrawerProps {
  fqdn: string;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}

export function DomainInfoDrawer({
  fqdn,
  open: controlledOpen,
  onOpenChange,
  children,
}: PropsWithChildren<DomainInfoDrawerProps>) {
  const [internalOpen, setInternalOpen] = useState(false);
  const open = controlledOpen ?? internalOpen;
  const drawerId = useId();
  const manager = useDrawerManager();
  const [disableTab, setDisableTab] = useState<Record<string, boolean>>({});
  const [selectedFqdn, setSelectedFqdn] = useState(fqdn);
  const { mutate, isPending } = useAddCustomDomains();

  const closeDrawer = useCallback(() => {
    setInternalOpen(false);
    onOpenChange?.(false);
    manager?.unregister(drawerId);
  }, [drawerId, manager, onOpenChange]);

  useEffect(() => {
    if (open) {
      setSelectedFqdn(fqdn);
    }
  }, [fqdn, open]);

  useEffect(() => {
    if (open) {
      manager?.register(drawerId, closeDrawer);
    } else {
      manager?.unregister(drawerId);
    }

    return () => manager?.unregister(drawerId);
  }, [closeDrawer, drawerId, manager, open]);

  return (
    <Drawer.Root
      size="md"
      open={open}
      onOpenChange={(details) => {
        setInternalOpen(details.open);
        if (details.open) {
          manager?.register(drawerId, closeDrawer);
        } else {
          manager?.unregister(drawerId);
        }
        onOpenChange?.(details.open);
      }}
    >
      {children && <Drawer.Trigger asChild>{children}</Drawer.Trigger>}
      <Portal>
        <Drawer.Backdrop />
        <Drawer.Positioner>
          <Drawer.Content>
            <Drawer.Header position="sticky" top={0} bg="bg" zIndex={2}>
              <Drawer.Title display="flex" alignItems="center" gap={2}>
                {selectedFqdn}
                <Button
                  focusRing="none"
                  variant="plain"
                  size="xs"
                  color="blue.fg"
                  opacity={0.8}
                  _hover={{ opacity: 1, textDecoration: "underline" }}
                  onClick={() => mutate([selectedFqdn])}
                  loading={isPending}
                >
                  add to custom blocklist
                </Button>
              </Drawer.Title>
              <Drawer.CloseTrigger asChild>
                <CloseButton size="sm" />
              </Drawer.CloseTrigger>
            </Drawer.Header>
            <Drawer.Body pt={0}>
              <Tabs.Root defaultValue="analysis">
                <Tabs.List position="sticky" top={0} bg="bg" zIndex={1}>
                  <Tabs.Trigger value="analysis" disabled={disableTab.analysis}>
                    Threat Analysis
                  </Tabs.Trigger>
                  <Tabs.Trigger value="urlscan" disabled={disableTab.urlScan}>
                    URL Scan
                  </Tabs.Trigger>
                  <Tabs.Trigger value="dns" disabled={disableTab.dns}>
                    DNS Results
                  </Tabs.Trigger>
                </Tabs.List>
                <Tabs.Content value="analysis">
                  <DomainAnalysis
                    fqdn={selectedFqdn}
                    onError={() => setDisableTab((prev) => ({ ...prev, analysis: true }))}
                  />
                </Tabs.Content>
                <Tabs.Content value="urlscan">
                  <UrlScan
                    fqdn={selectedFqdn}
                    onError={() => setDisableTab((prev) => ({ ...prev, urlScan: true }))}
                  />
                </Tabs.Content>
                <Tabs.Content value="dns">
                  <DnsResult
                    fqdn={selectedFqdn}
                    onError={() => setDisableTab((prev) => ({ ...prev, dns: true }))}
                  />
                </Tabs.Content>
              </Tabs.Root>
            </Drawer.Body>
          </Drawer.Content>
        </Drawer.Positioner>
      </Portal>
    </Drawer.Root>
  );
}
