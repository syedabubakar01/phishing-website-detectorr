import socket
import ssl
from datetime import datetime

def get_ssl_info(domain):
    """Establishes a direct connection with the host port to pull authentic certificate metrics."""
    error_fallback = {"ssl_valid": False, "issuer": "Unknown", "expiry_date": "Unknown", "days_left": 0}
    try:
        clean_host = str(domain).strip().lower().split("/")[0].split(":")[0]
        context = ssl.create_default_context()
        context.timeout = 4.0
        
        with socket.create_connection((clean_host, 443), timeout=4.0) as sock:
            with context.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = sock.getpeercert() if hasattr(sock, 'getpeercert') else ssock.getpeercert()
                
                if not cert:
                    return error_fallback

                # Extract Issuer Organization
                issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                issuer = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown CA'))
                
                # Parse Certificate Expiration
                expiry_str = cert.get('notAfter')
                if not expiry_str:
                    return error_fallback
                    
                expiry_date = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.utcnow()).days
                
                return {
                    "ssl_valid": True if days_left > 0 else False,
                    "issuer": issuer,
                    "expiry_date": expiry_date.strftime("%d-%m-%Y"),
                    "days_left": max(0, days_left)
                }
    except Exception:
        return error_fallback