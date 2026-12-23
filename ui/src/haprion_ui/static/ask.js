(() => {
  //
  // The one way a page script asks the server for something (review 26-12-23,
  // F1, U3). Fourteen places called `fetch` themselves, and each had to
  // remember three things that most of them did not:
  //
  // - an answer that never ends. A connection that is accepted and then says
  //   nothing, or stops in the middle of a body, left the page waiting for as
  //   long as it was open. The time covers the whole answer, body included;
  // - an answer that is no longer wanted. Two questions do not come back in
  //   the order they were asked, and the older one drew over the newer;
  // - a body that breaks while it is read, which is no answer either.
  //
  // `ask` resolves with the whole answer or rejects. A channel is for a place
  // on the page that shows one thing at a time: a new question on it, or
  // `cancel`, ends the one before, whose promise rejects with an error
  // `superseded` knows - the one rejection that is nobody's to handle, since
  // what replaced it decides what is shown.
  //
  // The proxy in front of the web gives it 60 s, so an answer later than this
  // is not coming. A page that asks by itself, over and over, gives up sooner.
  //
  const LIMIT = 65000;
  const BACKGROUND = 20000;

  const named = (name, message) => Object.assign(new Error(message), { name });
  const superseded = (error) => Boolean(error) && error.name === "Superseded";

  const ask = async (href, { limit = LIMIT, signal, ...init } = {}) => {
    const stop = new AbortController();
    const cancel = () => stop.abort(named("Superseded", "a later question took over"));
    if (signal) {
      if (signal.aborted) cancel();
      else signal.addEventListener("abort", cancel, { once: true });
    }
    const timer = window.setTimeout(() => stop.abort(named("TimedOut", "no answer in time")), limit);
    try {
      const response = await fetch(href, { credentials: "same-origin", ...init, signal: stop.signal });
      const text = await response.text();
      stop.signal.throwIfAborted();
      return {
        ok: response.ok,
        status: response.status,
        redirected: response.redirected,
        url: response.url,
        text,
        page: () => new DOMParser().parseFromString(text, "text/html"),
        json: () => JSON.parse(text),
      };
    } catch (error) {
      //
      // Whatever broke off, the reason is the one it was stopped for: a body
      // cut by an abort is reported by some browsers as an error of its own.
      //
      throw stop.signal.aborted ? stop.signal.reason : error;
    } finally {
      window.clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", cancel);
    }
  };

  const channel = () => {
    let latest = null;
    const cancel = () => {
      if (latest) latest.abort();
      latest = null;
    };
    const next = async (href, options = {}) => {
      cancel();
      const mine = new AbortController();
      latest = mine;
      try {
        return await ask(href, { ...options, signal: mine.signal });
      } finally {
        if (latest === mine) latest = null;
      }
    };
    return { ask: next, cancel };
  };

  window.haproxyUi = Object.assign(window.haproxyUi || {}, { ask, channel, superseded, BACKGROUND });
})();
