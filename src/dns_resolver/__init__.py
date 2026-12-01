from dns_resolver import transport
from dns_resolver import response
from dns_resolver import resolver
from pprint import pprint

def main() -> None:
    reply_bytes = transport.send_query("198.41.0.4", "bbc.co.uk", rd=0)
    message = response.parse_response(reply_bytes)
    
    glue = resolver.find_next_server(message)
    pprint(glue, width=160)
    
    # pprint(message, width=160)

