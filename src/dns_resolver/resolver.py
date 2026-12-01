from dns_resolver import response
from dns_resolver.constants import response_types
from dns_resolver import transport

def find_next_server(message: response.Message) -> str | None:
    return next(
        (glue.rdata
        for ns in message.authorities if ns.rtype == response_types.TYPE_NS
        for glue in message.additional if glue.name == ns.rdata and glue.rtype == response_types.TYPE_A),
        None,
    ) 
    
def find_server(name: str, server_ip: str = "198.41.0.4") -> list[str]:
    counter: int = 1
    
    while True:
        if counter > 10:
            raise RuntimeError("Too many referrals")
        reply_bytes = transport.send_query(server_ip, name)
        message = response.parse_response(reply_bytes)
        
        if message.answers == []:
            counter += 1
            server_ip = find_next_server(message)
            if server_ip is None:
                raise RuntimeError("No glue record for next server")
            continue
        else:
            answers = [answer.rdata for answer in message.answers if answer.rtype == response_types.TYPE_A]
            return answers
        