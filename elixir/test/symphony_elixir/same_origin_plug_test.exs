defmodule SymphonyElixirWeb.SameOriginPlugTest do
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test

  alias SymphonyElixirWeb.SameOriginPlug

  @opts SameOriginPlug.init([])

  test "allows unsafe requests without browser origin headers" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> SameOriginPlug.call(@opts)

    refute conn.halted
  end

  test "allows same-origin unsafe requests" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("origin", "http://www.example.com")
      |> SameOriginPlug.call(@opts)

    refute conn.halted
  end

  test "allows safe requests from another origin" do
    conn =
      :get
      |> conn("/api/v1/state")
      |> put_req_header("origin", "http://attacker.example")
      |> SameOriginPlug.call(@opts)

    refute conn.halted
  end

  test "rejects unsafe requests from another origin" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("origin", "http://attacker.example")
      |> SameOriginPlug.call(@opts)

    assert conn.halted
    assert conn.status == 403

    assert Jason.decode!(conn.resp_body) == %{
             "error" => %{
               "code" => "cross_origin_request_forbidden",
               "message" => "Cross-origin unsafe requests are not allowed"
             }
           }
  end

  test "rejects unsafe requests with cross-site fetch metadata" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("sec-fetch-site", "cross-site")
      |> SameOriginPlug.call(@opts)

    assert conn.halted
    assert conn.status == 403
  end

  test "rejects unsafe requests with same-site fetch metadata" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("sec-fetch-site", "same-site")
      |> SameOriginPlug.call(@opts)

    assert conn.halted
    assert conn.status == 403
  end

  test "allows unsafe requests with a same-origin referer" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("referer", "http://www.example.com/dashboard")
      |> SameOriginPlug.call(@opts)

    refute conn.halted
  end

  test "rejects unsafe requests with a cross-origin referer" do
    conn =
      :post
      |> conn("/api/v1/refresh")
      |> put_req_header("referer", "http://attacker.example/dashboard")
      |> SameOriginPlug.call(@opts)

    assert conn.halted
    assert conn.status == 403
  end
end
