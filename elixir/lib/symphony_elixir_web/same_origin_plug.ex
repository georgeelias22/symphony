defmodule SymphonyElixirWeb.SameOriginPlug do
  @moduledoc """
  Rejects browser-originated unsafe requests from other origins.
  """

  @behaviour Plug

  alias Plug.Conn

  @unsafe_methods MapSet.new(["DELETE", "PATCH", "POST", "PUT"])
  @forbidden_fetch_sites MapSet.new(["cross-site", "same-site"])

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(%Conn{} = conn, _opts) do
    if unsafe_method?(conn.method) and cross_origin?(conn) do
      reject(conn)
    else
      conn
    end
  end

  defp unsafe_method?(method) when is_binary(method), do: MapSet.member?(@unsafe_methods, method)
  defp unsafe_method?(_method), do: false

  defp cross_origin?(conn) do
    case Conn.get_req_header(conn, "origin") do
      [] -> forbidden_fetch_site?(conn) or cross_origin_referer?(conn)
      origins -> not Enum.all?(origins, &same_origin?(conn, &1))
    end
  end

  defp forbidden_fetch_site?(conn) do
    conn
    |> Conn.get_req_header("sec-fetch-site")
    |> Enum.map(&String.downcase/1)
    |> Enum.any?(&MapSet.member?(@forbidden_fetch_sites, &1))
  end

  defp cross_origin_referer?(conn) do
    conn
    |> Conn.get_req_header("referer")
    |> Enum.any?(&(not same_origin?(conn, &1)))
  end

  defp same_origin?(conn, origin) when is_binary(origin) do
    with %URI{scheme: scheme, host: host} = uri when scheme in ["http", "https"] and is_binary(host) <-
           URI.parse(origin),
         request_scheme <- Atom.to_string(conn.scheme),
         true <- scheme == request_scheme,
         true <- String.downcase(host) == String.downcase(conn.host),
         true <- origin_port(uri) == request_port(conn) do
      true
    else
      _ -> false
    end
  end

  defp same_origin?(_conn, _origin), do: false

  defp origin_port(%URI{scheme: scheme, port: nil}), do: default_port(scheme)
  defp origin_port(%URI{port: port}) when is_integer(port), do: port

  defp request_port(%Conn{port: port}) when is_integer(port), do: port
  defp request_port(%Conn{scheme: scheme}), do: default_port(Atom.to_string(scheme))

  defp default_port("https"), do: 443
  defp default_port(_scheme), do: 80

  defp reject(conn) do
    body =
      Jason.encode!(%{
        error: %{
          code: "cross_origin_request_forbidden",
          message: "Cross-origin unsafe requests are not allowed"
        }
      })

    conn
    |> Conn.put_resp_content_type("application/json")
    |> Conn.send_resp(403, body)
    |> Conn.halt()
  end
end
