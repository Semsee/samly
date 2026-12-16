defmodule Samly.SPHandler do
  @moduledoc false

  require Logger
  import Plug.Conn
  alias Plug.Conn
  require Samly.Esaml
  alias Samly.{Assertion, Esaml, Helper, IdpData, RequestState, State, Subject}

  import Samly.RouterUtil, only: [ensure_sp_uris_set: 2, send_saml_request: 5, redirect: 3]

  def send_metadata(conn) do
    %IdpData{} = idp = conn.private[:samly_idp]
    %IdpData{esaml_idp_rec: _idp_rec, esaml_sp_rec: sp_rec} = idp
    sp = ensure_sp_uris_set(sp_rec, conn)
    metadata = Helper.sp_metadata(sp)

    conn
    |> put_resp_header("content-type", "text/xml")
    |> send_resp(200, metadata)

    # rescue
    #   error ->
    #     Logger.error("#{inspect error}")
    #     conn |> send_resp(500, "request_failed")
  end

  def consume_signin_response(conn) do
    %IdpData{id: idp_id} = idp = conn.private[:samly_idp]
    %IdpData{pre_session_create_pipeline: pipeline, esaml_sp_rec: sp_rec} = idp
    sp = ensure_sp_uris_set(sp_rec, conn)

    saml_encoding = conn.body_params["SAMLEncoding"]
    saml_response = conn.body_params["SAMLResponse"]
    relay_state = conn.body_params["RelayState"] |> safe_decode_www_form()

    # The IdP's POST is cross-site, so the session cookie may not have come
    # with it; the request state travels in its own cookie (see RequestState).
    {conn, req_state} = RequestState.take(conn, sp)

    with(
      {:ok, assertion} <- Helper.decode_idp_auth_resp(sp, saml_encoding, saml_response),
      :ok <- validate_authresp(conn, req_state, assertion, relay_state),
      assertion = %{assertion | idp_id: idp_id},
      conn = conn |> put_private(:samly_assertion, assertion),
      {:halted, %Conn{halted: false} = conn} <- {:halted, pipethrough(conn, pipeline)}
    ) do
      updated_assertion = conn.private[:samly_assertion]
      computed = updated_assertion.computed
      assertion = %{assertion | computed: computed, idp_id: idp_id}

      nameid = assertion.subject.name
      assertion_key = {idp_id, nameid}
      conn = State.put_assertion(conn, assertion_key, assertion)
      target_url = auth_target_url(req_state, assertion, relay_state)

      conn
      |> configure_session(renew: true)
      |> put_session("samly_assertion_key", assertion_key)
      |> redirect(302, target_url)
    else
      {:halted, conn} ->
        conn

      {:error, reason} ->
        case idp do
          %IdpData{debug_mode: true} ->
            conn
            |> put_resp_header("content-type", "text/html")
            |> send_resp(
              403,
              "<html><body><div><h1>access_denied</h1><p><b>Error:</b><br /><pre><code>#{inspect(reason)}</code></pre></p><p><b>Raw Response:</b><br /><pre><code>#{saml_response}</code></pre></p></div></body></html"
            )

          _ ->
            conn |> send_resp(403, "access_denied #{inspect(reason)}")
        end
    end
  end

  # IDP-initiated flow auth response
  @spec validate_authresp(Conn.t(), RequestState.t() | nil, Assertion.t(), binary) ::
          :ok | {:error, atom}
  defp validate_authresp(conn, _req_state, %{subject: %{in_response_to: ""}}, relay_state) do
    idp_data = conn.private[:samly_idp]

    if idp_data.allow_idp_initiated_flow do
      if idp_data.allowed_target_urls do
        if relay_state in idp_data.allowed_target_urls do
          :ok
        else
          {:error, :invalid_target_url}
        end
      else
        :ok
      end
    else
      {:error, :idp_first_flow_not_allowed}
    end
  end

  # SP-initiated flow auth response.
  #
  # The response must answer the request this browser sent: same relay state,
  # same IdP, and an InResponseTo naming our AuthnRequest. Otherwise a response
  # minted for some other request (or browser) could be posted into this one.
  # With no request state at all (cookie missing or expired) nothing matches.
  defp validate_authresp(_conn, nil, _assertion, _relay_state) do
    {:error, :invalid_relay_state}
  end

  defp validate_authresp(conn, req_state, %{subject: subject}, relay_state) do
    %IdpData{id: idp_id} = conn.private[:samly_idp]

    cond do
      req_state.relay_state != relay_state ->
        {:error, :invalid_relay_state}

      req_state.idp_id != idp_id ->
        {:error, :invalid_idp_id}

      req_state.request_id != subject.in_response_to ->
        {:error, :invalid_in_response_to}

      true ->
        :ok
    end
  end

  defp pipethrough(conn, nil), do: conn

  defp pipethrough(conn, pipeline) do
    pipeline.call(conn, [])
  end

  defp auth_target_url(_req_state, %{subject: %{in_response_to: ""}}, ""), do: "/"
  defp auth_target_url(_req_state, %{subject: %{in_response_to: ""}}, url), do: url
  defp auth_target_url(req_state, _assertion, _relay_state), do: req_state.target_url || "/"

  def handle_logout_response(conn) do
    %IdpData{id: idp_id} = idp = conn.private[:samly_idp]
    %IdpData{esaml_idp_rec: _idp_rec, esaml_sp_rec: sp_rec} = idp
    sp = ensure_sp_uris_set(sp_rec, conn)

    saml_encoding = conn.body_params["SAMLEncoding"]
    saml_response = conn.body_params["SAMLResponse"]
    relay_state = conn.body_params["RelayState"] |> safe_decode_www_form()

    with(
      {:ok, _payload} <- Helper.decode_idp_signout_resp(sp, saml_encoding, saml_response),
      ^relay_state when relay_state != nil <- get_session(conn, "relay_state"),
      ^idp_id <- get_session(conn, "idp_id"),
      target_url when target_url != nil <- get_session(conn, "target_url")
    ) do
      conn
      |> configure_session(drop: true)
      |> redirect(302, target_url)
    else
      error -> conn |> send_resp(403, "invalid_request #{inspect(error)}")
    end

    # rescue
    #   error ->
    #     Logger.error("#{inspect error}")
    #     conn |> send_resp(500, "request_failed")
  end

  # non-ui logout request from IDP
  def handle_logout_request(conn) do
    %IdpData{id: idp_id} = idp = conn.private[:samly_idp]
    %IdpData{esaml_idp_rec: idp_rec, esaml_sp_rec: sp_rec} = idp
    sp = ensure_sp_uris_set(sp_rec, conn)

    saml_encoding = conn.body_params["SAMLEncoding"]
    saml_request = conn.body_params["SAMLRequest"]
    relay_state = conn.body_params["RelayState"] |> safe_decode_www_form()

    case Helper.decode_idp_signout_req(sp, saml_encoding, saml_request) do
      {:ok, payload} ->
        Esaml.esaml_logoutreq(name: nameid, issuer: _issuer) = payload
        assertion_key = {idp_id, nameid}

        {conn, return_status} =
          case State.get_assertion(conn, assertion_key) do
            %Assertion{idp_id: ^idp_id, subject: %Subject{name: ^nameid}} ->
              conn = State.delete_assertion(conn, assertion_key)
              {conn, :success}

            _ ->
              {conn, :denied}
          end

        {idp_signout_url, resp_xml_frag} = Helper.gen_idp_signout_resp(sp, idp_rec, return_status)

        conn
        |> configure_session(drop: true)
        |> send_saml_request(
          idp_signout_url,
          idp.use_redirect_for_req,
          resp_xml_frag,
          relay_state
        )

      error ->
        Logger.error("#{inspect(error)}")
        {idp_signout_url, resp_xml_frag} = Helper.gen_idp_signout_resp(sp, idp_rec, :denied)

        conn
        |> send_saml_request(
          idp_signout_url,
          idp.use_redirect_for_req,
          resp_xml_frag,
          relay_state
        )
    end

    # rescue
    #   error ->
    #     Logger.error("#{inspect error}")
    #     conn |> send_resp(500, "request_failed")
  end

  defp safe_decode_www_form(nil), do: ""
  defp safe_decode_www_form(data), do: URI.decode_www_form(data)
end
