from urllib.parse import urlparse, parse_qs, quote, unquote
import ipaddress
import requests
import json
import socket


def assert_public_target(url):
    # SSRF guard: the proxy fetches arbitrary ?url= targets on behalf of
    # visitors, so refuse anything that isn't a public http(s) address —
    # otherwise a request like ?url=http://192.168.1.1 probes the home
    # network the proxy runs in. is_global excludes loopback, RFC1918,
    # link-local, CGNAT and reserved ranges in one check.
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"blocked target: scheme '{parsed.scheme}' not allowed")
    host = parsed.hostname
    if not host:
        raise ValueError("blocked target: no host in url")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError(f"blocked target: cannot resolve '{host}'")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError(f"blocked target: '{host}' resolves to non-public address")


class Requester:
    def __init__(self, url):
        parsed_url = urlparse(url)
        self.url = url
        self.schema = parsed_url.scheme
        self.domain = parsed_url.netloc
        self.query_params = self.query(parsed_url)
        self.host = self.get_host(parsed_url)
        self.path = parsed_url.path
        params = self.query_params.copy()
        params.pop("url", None)
        params.pop("type", None)
        params.pop("headers", None)
        params.pop("method", None)
        params.pop("json", None)
        params.pop("params", None)
        self.remaining_params = params
        self.req_url = self.host + self.path+"?" + self.query_string(params)
        self.base_headers = {
            'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)'
                          ' Chrome/114.0.0.0 Safari/537.36',
            'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,'
                      'image/webp,image/apng,*/*;q=0.8',
            'connection': 'keep-alive',
            'referer': None,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": "Linux",
        }

    def full(self, path_qs):
        return self.host + path_qs

    def get(self, data=None, headers=None, method='get', json_data=None, additional_params=None, cookies=None):
        headers = self.headers(headers)
        try:
            additional_params = json.loads(additional_params)
        except (json.JSONDecodeError, TypeError):
            pass
        additional_params = {} if additional_params is None or type(additional_params) != dict else additional_params
        cookies = cookies if cookies else {}
        json_data = {} if json_data is None else json_data
        if additional_params:
            self.req_url += "&" if "=" in self.req_url else ""
            self.req_url += self.query_string(additional_params)
        self.req_url = self.req_url.replace("%3F", "&").replace("%3f", "&").replace("%3D", "=").replace("%3d", "=").replace("%20", " ")
        assert_public_target(self.req_url)
        print(f"getting {self.req_url} with")
        if method == "post":
            data = requests.post(self.req_url, headers=headers, data=data, timeout=35,
                                 json=json_data, allow_redirects=False, cookies=cookies)
        else:
            data = requests.get(self.req_url, headers=headers, data=data, timeout=35,
                                json=json_data, allow_redirects=False, cookies=cookies)
        return [data.content, data.headers, data.status_code, data.cookies]

    def headers(self, headers):
        header = self.base_headers.copy()
        header.update(headers if headers is not None else header)
        for key in [
            "host", "cookie", "cf-connecting-ip", "x-forwarded-for",
            "x-real-ip", "cf-ray", "cf-visitor", "cf-ipcountry",
            "cdn-loop", "x-forwarded-proto", "true-client-ip",
            "x-forwarded-host", "forwarded",
        ]:
            header.pop(key, None)
        return header

    def safe(self, url):
        url = urlparse(url)
        queries = self.query(url)
        host = self.get_host(url)
        path = url.path
        return host + path + ("?" + self.query_string(queries) if queries else "")

    @staticmethod
    def safe_sub(url):
        return quote(url)

    @staticmethod
    def query(parsed_url):
        return {k: unquote(str(v[0]), 'utf-8') for k, v in dict(parse_qs(parsed_url.query)).items()}

    @staticmethod
    def query_string(queries: dict):
        strings = []
        for query in queries:
            strings.append(query + "=" + quote(queries[query]))
        return "&".join(strings)

    @staticmethod
    def get_host(parsed_url):
        host = parsed_url.scheme + '://' + parsed_url.netloc
        return host

    @staticmethod
    def m3u8(content):
        """
        it has been implemented in th cors.py file
        may be moved here in the future (not sure)
        :param content:
        :return:
        """
        pass

    def __str__(self):
        return f'Domain: {self.domain}\nScheme: {self.schema}\nPath: {self.path}\nquery parameters: {self.query_params}'

    @staticmethod
    def _cf_c(pgd):
        if "_cf_chl_opt" in pgd and "":
            pass


if __name__ == "__main__":
    _url = "https://example.com/test.mp4?token=3892&idea=2(]/s[e3r2&url=https%3A//example.com/test.mp4%3Ftoken%3D3892%26idea%3D2%28%5D/s%5Be3r2"
    er = Requester(_url)
    print(er)
