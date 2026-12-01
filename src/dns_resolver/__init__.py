from dns_resolver import transport
from dns_resolver import response
from dns_resolver import resolver
from pprint import pprint

def main() -> None:
    resolver.find_server("bbc.co.uk")

