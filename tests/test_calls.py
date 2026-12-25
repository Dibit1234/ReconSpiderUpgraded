from reconspider.calls import find_bases, find_calls


def calls(text):
    return {(m, p): f for m, p, f in find_calls(text)}


def test_addresses_methods_and_fields():
    got = calls("""
    axios.get("/orders"); t.post(`/orders/${e.id}/refund`,{reason:n,amount:r});
    a.Z.put("/users/"+t+"/role",{role:"admin",meta:{x:1}});
    n.delete("/cards/".concat(t,"/files/").concat(r));
    fetch(`${API}/profile`,{method:"PATCH",headers:h,body:JSON.stringify({displayName:a,bio})});
    fetch("/search?q="+q+"&page=2");
    r({url:"/reports/export",method:"post",data:{format:f}}); $.ajax({type:"POST",url:"/coupon/apply",data:{code:c}});
    x.open("DELETE","/sessions/current"); $http.get("https://api.shop.test/v2/items");
    """)
    assert got == {
        ("GET", "/orders"): [], ("POST", "/orders/{}/refund"): ["amount", "reason"], ("PUT", "/users/{}/role"): ["meta", "role"],
        ("DELETE", "/cards/{}/files/{}"): [], ("PATCH", "/profile"): ["bio", "displayName"], ("GET", "/search"): ["page", "q"],
        ("POST", "/reports/export"): ["format"], ("POST", "/coupon/apply"): ["code"], ("DELETE", "/sessions/current"): [],
        ("GET", "https://api.shop.test/v2/items"): [],
    }


def test_what_is_no_request():
    assert calls("""
    map.get("key"); _.get(o,"a.b"); m.get("/"); cache.get('/static/logo.svg'); el.post("hello"); headers.get("content-type");
    {url:"/images/x.png"} {url:"/about"} "a".concat("b"); new Map().delete("/")
    fetch("/a1/list").then(r=>r.json()); other({method:"POST"})
    """) == {("GET", "/a1/list"): []}


def test_bases():
    assert find_bases('axios.create({baseURL:"/api/v1"});const API_URL="https://api.shop.test";basePath:""') == {"/api/v1", "https://api.shop.test"}


def test_large_input_is_fast():
    import time

    text = ('a.post("/x/"+' + "b" * 50 + ',{c:1});' + "(" * 40 + "`${" * 30) * 4000
    began = time.time()
    list(find_calls(text))
    assert time.time() - began < 5
