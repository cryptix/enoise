%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%%
%%% @doc Module implementing a gen_server for holding a handshaked
%%% Noise connection over gen_tcp.
%%%
%%% Some care is needed since the underlying transmission is broken up
%%% into Noise packets, so we need some buffering.
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(enoise_connection).

-export([ controlling_process/2
        , close/1
        , send/2
        , set_active/2
        , start_link/5
        ]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-record(enoise, { pid }).

%% Cable framing constants
-define(MAX_SEGMENT_SIZE, 65519). % Maximum plaintext per segment
-define(MAC_SIZE, 16).             % AEAD tag size
-define(LENGTH_CIPHERTEXT_SIZE, 20). % 4 bytes length + 16 MAC

-record(state, {rx, tx, owner, owner_ref, tcp_sock, active, msgbuf = [], rawbuf = <<>>,
                cable_state = expecting_length, % expecting_length | {expecting_segments, Remaining, Collected}
                cable_buffer = <<>>}).

%% -- API --------------------------------------------------------------------
start_link(TcpSock, Rx, Tx, Owner, {Active0, Buf}) ->
    Active = case Active0 of
                 true -> true;
                 once -> {once, false}
             end,
    State = #state{ rx = Rx, tx = Tx, owner = Owner,
                    tcp_sock = TcpSock, active = Active },

    case gen_server:start_link(?MODULE, [State], []) of
        {ok, Pid} ->
            case gen_tcp:controlling_process(TcpSock, Pid) of
                ok ->
                    %% Changing controlling process require a bit of
                    %% fiddling with already received and delivered content...
                    [ Pid ! {tcp, TcpSock, Buf} || Buf /= <<>> ],
                    flush_tcp(Pid, TcpSock),
                    {ok, Pid};
                Err = {error, _} ->
                    close(Pid),
                    Err
            end;
        Err = {error, _} ->
            Err
    end.

-spec send(Noise :: pid(), Data :: binary()) -> ok | {error, term()}.
send(Noise, Data) ->
    gen_server:call(Noise, {send, Data}).

-spec set_active(Noise :: pid(), Active :: true | once) -> ok | {error, term()}.
set_active(Noise, Active) ->
    gen_server:call(Noise, {active, self(), Active}).

-spec close(Noise :: pid()) -> ok | {error, term()}.
close(Noise) ->
    gen_server:call(Noise, close).

-spec controlling_process(Noise :: pid(), NewPid :: pid()) -> ok | {error, term()}.
controlling_process(Noise, NewPid) ->
    gen_server:call(Noise, {controlling_process, self(), NewPid}, 100).

%% -- gen_server callbacks ---------------------------------------------------
init([#state{owner = Owner} = State]) ->
    OwnerRef = erlang:monitor(process, Owner),
    {ok, State#state{owner_ref = OwnerRef}}.

handle_call(close, _From, S) ->
    {stop, normal, ok, S};
handle_call(_Call, _From, S = #state{ tcp_sock = closed }) ->
    {reply, {error, closed}, S};
handle_call({send, Data}, _From, S) ->
    {Res, S1} = handle_send(S, Data),
    {reply, Res, S1};
handle_call({controlling_process, OldPid, NewPid}, _From, S) ->
    {Res, S1} = handle_control_change(S, OldPid, NewPid),
    {reply, Res, S1};
handle_call({active, Pid, NewActive}, _From, S) ->
    {Res, S1} = handle_active(S, Pid, NewActive),
    {reply, Res, S1}.

handle_cast(_Msg, S) ->
    {noreply, S}.

handle_info({tcp, TS, Data}, S = #state{ tcp_sock = TS, owner = O }) ->
    try
        {S1, Msgs} = handle_data(S, Data),
        S2 = handle_msgs(S1#state{ msgbuf = S1#state.msgbuf ++ Msgs }),
        set_active(S2),
        {noreply, S2}
    catch error:{enoise_error, _} ->
        %% We are not likely to recover, but leave the decision to upstream
        O ! {enoise_error, TS, decrypt_error},
        {noreply, S}
    end;
handle_info({tcp_closed, TS}, S = #state{ tcp_sock = TS, owner = O }) ->
    O ! {tcp_closed, TS},
    {noreply, S#state{ tcp_sock = closed }};
handle_info({'DOWN', OwnerRef, process, _, normal},
            S = #state { tcp_sock = TS, owner_ref = OwnerRef }) ->
    close_tcp(TS),
    {stop, normal, S#state{ tcp_sock = closed, owner_ref = undefined }};
handle_info({'DOWN', _, _, _, _}, S) ->
    %% Ignore non-normal monitor messages - we are linked.
    {noreply, S};
handle_info(_Msg, S) ->
    {noreply, S}.

terminate(_Reason, #state{ tcp_sock = TcpSock, owner_ref = ORef }) ->
    [ gen_tcp:close(TcpSock) || TcpSock /= closed ],
    [ erlang:demonitor(ORef, [flush]) || ORef /= undefined ],
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.


%% -- Local functions --------------------------------------------------------
handle_control_change(S = #state{ owner = Pid, owner_ref = OldRef }, Pid, NewPid) ->
    NewRef = erlang:monitor(process, NewPid),
    erlang:demonitor(OldRef, [flush]),
    {ok, S#state{ owner = NewPid, owner_ref = NewRef }};
handle_control_change(S, _OldPid, _NewPid) ->
    {{error, not_owner}, S}.

handle_active(S = #state{ owner = Pid, tcp_sock = TcpSock }, Pid, Active) ->
    case Active of
        true ->
            inet:setopts(TcpSock, [{active, true}]),
            {ok, handle_msgs(S#state{ active = true })};
        once ->
            S1 = handle_msgs(S#state{ active = {once, false} }),
            set_active(S1),
            {ok, S1}
    end;
handle_active(S, _Pid, _NewActive) ->
    {{error, not_owner}, S}.

%% Cable framing: state machine for length + segments
handle_data(S = #state{ cable_buffer = Buf, cable_state = CableState, rx = Rx }, Data) ->
    NewBuf = <<Buf/binary, Data/binary>>,
    process_cable_frames(S#state{ cable_buffer = NewBuf }, []).

process_cable_frames(S = #state{ cable_buffer = Buf, cable_state = expecting_length, rx = Rx }, Acc) ->
    case byte_size(Buf) >= ?LENGTH_CIPHERTEXT_SIZE of
        true ->
            <<LengthCiphertext:?LENGTH_CIPHERTEXT_SIZE/binary, Rest/binary>> = Buf,
            case enoise_cipher_state:decrypt_with_ad(Rx, <<>>, LengthCiphertext) of
                {ok, Rx1, <<TotalCiphertextLen:32/little-unsigned-integer>>} ->
                    % Now expect segments
                    S1 = S#state{
                        cable_buffer = Rest,
                        cable_state = {expecting_segments, TotalCiphertextLen, <<>>},
                        rx = Rx1
                    },
                    process_cable_frames(S1, Acc);
                {error, _} ->
                    error({enoise_error, decrypt_length_failed})
            end;
        false ->
            % Not enough data yet
            {S#state{ cable_buffer = Buf }, lists:reverse(Acc)}
    end;

process_cable_frames(S = #state{ cable_buffer = Buf, cable_state = {expecting_segments, Remaining, Collected}, rx = Rx }, Acc) ->
    if
        Remaining =:= 0 ->
            % Message complete!
            S1 = S#state{
                cable_state = expecting_length,
                cable_buffer = Buf
            },
            process_cable_frames(S1, [Collected | Acc]);
        Remaining > 0 ->
            % Calculate next segment ciphertext size
            MaxSegmentCiphertext = ?MAX_SEGMENT_SIZE + ?MAC_SIZE,
            NextSegmentSize = min(Remaining, MaxSegmentCiphertext),

            case byte_size(Buf) >= NextSegmentSize of
                true ->
                    <<SegmentCiphertext:NextSegmentSize/binary, Rest/binary>> = Buf,
                    case enoise_cipher_state:decrypt_with_ad(Rx, <<>>, SegmentCiphertext) of
                        {ok, Rx1, PlaintextSegment} ->
                            NewCollected = <<Collected/binary, PlaintextSegment/binary>>,
                            NewRemaining = Remaining - NextSegmentSize,
                            S1 = S#state{
                                cable_buffer = Rest,
                                cable_state = {expecting_segments, NewRemaining, NewCollected},
                                rx = Rx1
                            },
                            process_cable_frames(S1, Acc);
                        {error, _} ->
                            error({enoise_error, decrypt_segment_failed})
                    end;
                false ->
                    % Not enough data yet
                    {S, lists:reverse(Acc)}
            end;
        true ->
            error({enoise_error, negative_remaining_bytes})
    end.

handle_msgs(S = #state{ msgbuf = [] }) ->
    S;
handle_msgs(S = #state{ msgbuf = Msgs, active = true, owner = Owner }) ->
    [ Owner ! {noise, #enoise{ pid = self() }, Msg} || Msg <- Msgs ],
    S#state{ msgbuf = [] };
handle_msgs(S = #state{ msgbuf = [Msg | Msgs], active = {once, Delivered}, owner = Owner }) ->
    case Delivered of
        true  ->
            S;
        false ->
            Owner ! {noise, #enoise{ pid = self() }, Msg},
            S#state{ msgbuf = Msgs, active = {once, true} }
    end.

%% Cable framing on send: segment message, send length + segments
handle_send(S = #state{ tcp_sock = TcpSock, tx = Tx }, Data) ->
    MessageLen = byte_size(Data),

    % Segment the message
    Segments = segment_message(Data, []),

    % Calculate total ciphertext length (plaintext + MAC for each segment)
    NumSegments = length(Segments),
    TotalCiphertextLen = MessageLen + (NumSegments * ?MAC_SIZE),

    % Encrypt length prefix
    LengthBytes = <<TotalCiphertextLen:32/little-unsigned-integer>>,
    {ok, Tx1, LengthCiphertext} = enoise_cipher_state:encrypt_with_ad(Tx, <<>>, LengthBytes),

    % Encrypt and send all segments
    case send_cable_frame(TcpSock, Tx1, LengthCiphertext, Segments) of
        {ok, TxFinal} ->
            {ok, S#state{ tx = TxFinal }};
        {error, _} = Err ->
            {Err, S}
    end.

segment_message(<<>>, Acc) ->
    lists:reverse(Acc);
segment_message(Data, Acc) when byte_size(Data) =< ?MAX_SEGMENT_SIZE ->
    lists:reverse([Data | Acc]);
segment_message(Data, Acc) ->
    <<Segment:?MAX_SEGMENT_SIZE/binary, Rest/binary>> = Data,
    segment_message(Rest, [Segment | Acc]).

send_cable_frame(TcpSock, Tx, LengthCiphertext, Segments) ->
    % Send length first
    case gen_tcp:send(TcpSock, LengthCiphertext) of
        ok ->
            send_segments(TcpSock, Tx, Segments);
        Err = {error, _} ->
            Err
    end.

send_segments(TcpSock, Tx, []) ->
    {ok, Tx};
send_segments(TcpSock, Tx, [Segment | Rest]) ->
    {ok, Tx1, Ciphertext} = enoise_cipher_state:encrypt_with_ad(Tx, <<>>, Segment),
    case gen_tcp:send(TcpSock, Ciphertext) of
        ok ->
            send_segments(TcpSock, Tx1, Rest);
        Err = {error, _} ->
            Err
    end.

set_active(#state{ msgbuf = [], active = {once, _}, tcp_sock = TcpSock }) ->
    inet:setopts(TcpSock, [{active, once}]);
set_active(_) ->
    ok.

flush_tcp(Pid, TcpSock) ->
    receive {tcp, TcpSock, Data} ->
        Pid ! {tcp, TcpSock, Data},
        flush_tcp(Pid, TcpSock)
    after 1 -> ok
    end.

close_tcp(closed) ->
    ok;
close_tcp(Sock) ->
    gen_tcp:close(Sock).
