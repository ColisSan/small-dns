from dns_resolver import response
from dns_resolver.constants import response_types

def find_next_server(message: response.Message) -> str | None:
    return next(
        (glue.rdata
        for ns in message.authorities if ns.rtype == response_types.TYPE_NS
        for glue in message.additional if glue.name == ns.rdata and glue.rtype == response_types.TYPE_A),
        None,
    ) 