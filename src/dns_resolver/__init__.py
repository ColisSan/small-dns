from dns_resolver import transport
from dns_resolver import response
from pprint import pprint

def main() -> None:
    reply_bytes = transport.send_query("198.41.0.4", "bbc.co.uk", rd=0)
    reply = response.parse_response(reply_bytes)
    
    
    pprint(reply, width=160)

