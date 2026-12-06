
import json
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException
from pathlib import Path


def parse_inventory(filename):
    path = Path(filename)

    with path.open("rb") as file:
        data = file.read(5 * 1024 * 1024 + 1)

    if len(data) > 5 * 1024 * 1024:
        raise ValueError("XML file exceeds 5 MB limit.")

    try:
        root = ET.fromstring(
            data,
            forbid_entities=True,
            forbid_external=True
        )
    except (ET.ParseError, DefusedXmlException) as error:
        raise ValueError("Invalid or unsafe XML report.") from error

    if root.tag != "nmaprun":
        raise ValueError("Not a valid Nmap report.")

    hosts = []

    for host in root.findall("host"):
        addresses = [
            address.get("addr")
            for address in host.findall("address")
            if address.get("addrtype") in ("ipv4", "ipv6")
        ]

        status = host.find("status")
        ports = []

        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")

            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": state.get("state") if state is not None else "unknown",
                "service": service.get("name", "unknown") if service is not None else "unknown",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "confidence": service.get("conf", "") if service is not None else "",
                "method": service.get("method", "") if service is not None else ""
            })

        hosts.append({
            "addresses": addresses,
            "status": status.get("state") if status is not None else "unknown",
            "ports": ports
        })

    return {
        "source": path.name,
        "scanner": root.get("scanner", "nmap"),
        "total_hosts": len(hosts),
        "open_ports": sum(
            port["state"] == "open"
            for host in hosts
            for port in host["ports"]
        ),
        "hosts": hosts
    }


def display_inventory(report):
    print("\n========== NETWORK INVENTORY ==========")

    for host in report["hosts"]:
        print("\nHost:", ", ".join(host["addresses"]))
        print("Status:", host["status"])
        print("-" * 50)

        for port in host["ports"]:
            product = (
                f'{port["product"]} {port["version"]}'
            ).strip() or "Not identified"

            print(
                f'{port["port"]}/{port["protocol"]} | '
                f'{port["state"]} | '
                f'{port["service"]} | {product}'
            )

    print("\n========== SUMMARY ==========")
    print("Hosts reported:", report["total_hosts"])
    print("Open ports reported:", report["open_ports"])
    print("[+] Inventory analysis completed.")


def save_inventory(report, filename):
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"[+] JSON report saved: {path}")
