"""The upstream listings, one module per upstream.

Each module has a pure parser of the listing's text, which raises
`UpstreamError` for text it cannot read rather than returning nothing, and a
source class that fetches it with a `Fetcher`.
"""
