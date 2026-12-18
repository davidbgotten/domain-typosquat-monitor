import socket

def resolve(domain: str) -> list[str]:
    """Return the IP addresses for a domain, or [] if it does not exist."""
    try:
        results = socket.getaddrinfo(domain, None)
    except socket.gaierror:
        return []
    return sorted({addr[4][0] for addr in results})