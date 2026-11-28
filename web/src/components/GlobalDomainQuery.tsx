import { type FormEvent, useState } from "react";
import { Button, CloseButton, Dialog, Field, Input, Portal, Stack } from "@chakra-ui/react";
import { useKey } from "react-use";
import { useCloseActiveDrawer } from "@/hooks/useCloseActiveDrawer";
import { DomainInfoDrawer } from "./DomainInfoDrawer";

function isValidFqdn(value: string) {
  const domain = value.trim().replace(/\.$/, "");
  if (domain.length === 0 || domain.length > 253) {
    return false;
  }

  const labels = domain.split(".");
  return (
    labels.length > 1 &&
    labels.every(
      (label) =>
        label.length > 0 && label.length <= 63 && /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i.test(label)
    )
  );
}

export function GlobalDomainQuery() {
  const closeActiveDrawer = useCloseActiveDrawer();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [domain, setDomain] = useState("");
  const [hasInteracted, setHasInteracted] = useState(false);
  const [drawerDomain, setDrawerDomain] = useState<string | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  useKey(
    "f",
    (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
        event.preventDefault();
        closeActiveDrawer();
        setDomain("");
        setHasInteracted(false);
        setDialogOpen(true);
      }
    },
    { event: "keydown" },
    [closeActiveDrawer]
  );

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const fqdn = domain.trim();
    if (!isValidFqdn(fqdn)) {
      return;
    }

    setDrawerDomain(fqdn);
    setDialogOpen(false);
    setDrawerOpen(true);
  };

  const isDomainValid = isValidFqdn(domain);
  const showDomainError = hasInteracted && !isDomainValid;

  return (
    <>
      <Dialog.Root open={dialogOpen} onOpenChange={(details) => setDialogOpen(details.open)}>
        <Portal>
          <Dialog.Backdrop />
          <Dialog.Positioner>
            <Dialog.Content>
              <form onSubmit={handleSubmit}>
                <Dialog.Header>
                  <Dialog.Title>DNS Query</Dialog.Title>
                </Dialog.Header>
                <Dialog.Body>
                  <Stack gap={4}>
                    <Field.Root required invalid={showDomainError}>
                      <Field.Label htmlFor="dns-query-domain">Domain name</Field.Label>
                      <Input
                        id="dns-query-domain"
                        autoFocus
                        value={domain}
                        onChange={(event) => {
                          setDomain(event.target.value);
                          setHasInteracted(true);
                        }}
                        onKeyDown={() => setHasInteracted(true)}
                        placeholder="example.com"
                      />
                      {showDomainError && (
                        <Field.ErrorText>
                          {domain.trim() ? "Enter a valid domain name" : "Domain name is required"}
                        </Field.ErrorText>
                      )}
                    </Field.Root>
                  </Stack>
                </Dialog.Body>
                <Dialog.Footer>
                  <Button type="button" variant="ghost" onClick={() => setDialogOpen(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" colorPalette="blue" disabled={!isDomainValid}>
                    Query
                  </Button>
                </Dialog.Footer>
                <Dialog.CloseTrigger asChild>
                  <CloseButton type="button" size="sm" />
                </Dialog.CloseTrigger>
              </form>
            </Dialog.Content>
          </Dialog.Positioner>
        </Portal>
      </Dialog.Root>
      {drawerDomain !== null && (
        <DomainInfoDrawer
          key={drawerDomain}
          fqdn={drawerDomain}
          open={drawerOpen}
          onOpenChange={setDrawerOpen}
        />
      )}
    </>
  );
}
