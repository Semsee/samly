defmodule Samly.RequestState do
  @moduledoc false

  # Carries what an SP-initiated sign-in must remember between sending the
  # AuthnRequest and receiving the IdP's response.
  #
  # The IdP answers with a cross-site POST, and a browser leaves `SameSite=Lax`
  # and `SameSite=Strict` cookies off such a request. Keeping this state in the
  # host application's session would therefore force that session cookie to be
  # `SameSite=None`. It lives in its own cookie instead: encrypted, short-lived,
  # scoped to the consume path, and holding nothing that authenticates anyone.
  # All it does is tie a response to the browser that asked for it.
  #
  # The cookie is always `Secure`, since browsers require that of a
  # `SameSite=None` cookie. Sign-in therefore needs HTTPS (or `localhost`).

  import Plug.Conn
  require Samly.Esaml
  alias Samly.Esaml

  @cookie "__Secure-samly_request"

  # Long enough for a password plus a second factor at the IdP.
  @max_age 600

  @type t :: %{
          relay_state: binary,
          idp_id: binary,
          target_url: binary,
          request_id: binary
        }

  @doc """
  Remember the state of a sign-in request until the IdP responds.

  `sp` is the esaml SP record with its URIs set; the cookie is scoped to the
  path of its consume URI. Needs `conn.secret_key_base`, which encrypts the
  cookie.
  """
  @spec put(Plug.Conn.t(), tuple, t) :: Plug.Conn.t()
  def put(conn, sp, %{relay_state: _, idp_id: _, target_url: _, request_id: _} = state) do
    opts = [encrypt: true, max_age: @max_age] ++ cookie_opts(sp)
    put_resp_cookie(conn, @cookie, state, opts)
  end

  @doc """
  Read the state of the sign-in request this browser sent, and forget it.

  The state is good for one response, so the cookie is deleted whatever the
  outcome. Returns `{conn, state}`, where `state` is `nil` when the cookie is
  absent, expired or was not written by us.
  """
  @spec take(Plug.Conn.t(), tuple) :: {Plug.Conn.t(), t | nil}
  def take(conn, sp) do
    conn = fetch_cookies(conn, encrypted: [@cookie])

    state =
      case conn.cookies[@cookie] do
        %{relay_state: _, idp_id: _, target_url: _, request_id: _} = state -> state
        _ -> nil
      end

    {delete_resp_cookie(conn, @cookie, cookie_opts(sp)), state}
  end

  @doc """
  Name of the cookie holding the request state.
  """
  @spec cookie_name() :: binary
  def cookie_name(), do: @cookie

  defp cookie_opts(sp) do
    [path: consume_path(sp), same_site: "None", secure: true, http_only: true]
  end

  defp consume_path(sp) do
    case sp |> Esaml.esaml_sp(:consume_uri) |> to_string() |> URI.parse() do
      %URI{path: "/" <> _ = path} -> path
      _ -> "/"
    end
  end
end
