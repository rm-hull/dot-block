import { Highlight, Link } from "@chakra-ui/react";
import { DomainInfoDrawer } from "./DomainInfoDrawer";

interface DomainLinkProps {
  fqdn: string;
  highlight?: string;
}

export function DomainLink({ fqdn, highlight }: DomainLinkProps) {
  return (
    <DomainInfoDrawer fqdn={fqdn}>
      <Link gap={0}>
        <Highlight query={highlight ?? ""} styles={{ bg: "yellow.subtle", color: "yellow.fg" }}>
          {fqdn}
        </Highlight>
      </Link>
    </DomainInfoDrawer>
  );
}
