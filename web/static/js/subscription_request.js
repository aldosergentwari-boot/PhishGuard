(() => {
  const $ = id => document.getElementById(id);
  const form = $("subscriptionRequestForm");
  let csrfToken = "";
  let countries = [];
  let availableCurrencies = new Set(["USD"]);
  let quoteSequence = 0;

  async function loadCsrf() {
    const response = await fetch("/api/auth/csrf", {credentials:"same-origin", cache:"no-store"});
    const data = await response.json();
    if (!response.ok || !data.csrf_token) {
      throw new Error("Secure session could not be verified. Please sign in again.");
    }
    csrfToken = data.csrf_token;
  }

  function formatMoney(amount, currency) {
    try {
      return new Intl.NumberFormat(undefined, {
        style:"currency", currency, maximumFractionDigits:2
      }).format(Number(amount));
    } catch (_) {
      return Number(amount).toFixed(2) + " " + currency;
    }
  }

  function preferredCountryCode() {
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    if (timezone === "Africa/Kigali") return "RW";
    const locale = navigator.language || "";
    const match = locale.match(/[-_]([A-Za-z]{2})$/);
    return match ? match[1].toUpperCase() : "";
  }

  async function refreshQuote() {
    const countryCode = $("countryCode").value;
    const currencyCode = $("currencyCode").value;
    if (!countryCode || !currencyCode) return;

    const sequence = ++quoteSequence;
    $("quoteValues").hidden = true;
    $("quoteStatus").textContent = "Updating exchange rate and calculating your price…";
    const params = new URLSearchParams({
      plan: $("selectedPlan").value,
      country_code: countryCode,
      currency_code: currencyCode
    });
    try {
      const response = await fetch("/api/billing/quote?" + params.toString(), {
        credentials:"same-origin", cache:"no-store"
      });
      const data = await response.json();
      if (sequence !== quoteSequence) return;
      if (!response.ok || !data.success || !data.quote) {
        throw new Error(data.error || "The price quote is temporarily unavailable.");
      }
      const quote = data.quote;
      $("quoteUsd").textContent = formatMoney(quote.base_amount_usd, "USD") + " USD";
      $("quoteLocal").textContent = quote.local_quote_available
        ? "Local equivalent: " + formatMoney(quote.local_amount, quote.local_currency)
        : "Local equivalent unavailable for this currency right now; you can still request payment in USD.";
      $("quoteRate").textContent = quote.local_quote_available
        ? "1 USD = " + Number(quote.local_exchange_rate).toLocaleString(undefined, {maximumFractionDigits:6}) +
          " " + quote.local_currency +
          (quote.exchange_rate_updated_at ? " · Rate updated: " + quote.exchange_rate_updated_at : "")
        : "The local exchange rate is unavailable; USD pricing remains available.";
      $("quotePayable").textContent = "Amount requested: " +
        formatMoney(quote.amount, quote.currency_code) + " " + quote.currency_code;
      $("quoteValues").hidden = false;
      $("quoteStatus").textContent = "USD remains the fixed base price. The converted amount is locked when you submit your request.";
      return quote;
    } catch (error) {
      if (sequence !== quoteSequence) return null;
      $("quoteStatus").textContent = error.message;
      return null;
    }
  }

  async function loadCurrencyOptions() {
    const response = await fetch("/api/billing/currency-options", {
      credentials:"same-origin", cache:"no-store"
    });
    const data = await response.json();
    if (!response.ok || !data.success || !Array.isArray(data.countries)) {
      throw new Error(data.error || "Country and currency options could not be loaded.");
    }
    countries = data.countries;
    availableCurrencies = new Set(Array.isArray(data.available_currencies) ? data.available_currencies : ["USD"]);
    availableCurrencies.add("USD");
    const countrySelect = $("countryCode");
    countrySelect.replaceChildren(new Option("Choose your country", ""));
    countries.forEach(country => {
      countrySelect.add(new Option(country.name + " (" + country.currency + ")", country.code));
    });
    countrySelect.disabled = false;

    const preferred = preferredCountryCode();
    countrySelect.value = countries.some(item => item.code === preferred)
      ? preferred
      : (countries.some(item => item.code === "RW") ? "RW" : "");
    updateCurrencyChoices();
  }

  function updateCurrencyChoices() {
    const country = countries.find(item => item.code === $("countryCode").value);
    const currencySelect = $("currencyCode");
    currencySelect.replaceChildren();
    if (!country) {
      currencySelect.add(new Option("Choose a country first", ""));
      currencySelect.disabled = true;
      return;
    }
    if (availableCurrencies.has(country.currency)) {
      currencySelect.add(new Option(country.currency + " (local currency)", country.currency));
    }
    if (country.currency !== "USD") {
      currencySelect.add(new Option("USD (United States Dollar)", "USD"));
    }
    currencySelect.disabled = false;
    // Never default to a local currency for which the rate provider has no
    // current or cached rate. USD is the authoritative fallback quote.
    currencySelect.value = availableCurrencies.has(country.currency) ? country.currency : "USD";
    refreshQuote();
  }

  async function init() {
    const response = await fetch("/api/auth/me", {credentials:"same-origin", cache:"no-store"});
    const data = await response.json();
    if (!response.ok || !data.authenticated) {
      $("accountNotice").textContent = "Sign in to the PhishGuard account you want upgraded before submitting a request.";
      $("submitRequest").disabled = true;
      $("feedback").innerHTML = 'Please <a href="/">return to PhishGuard and sign in</a>, then choose your plan again.';
      return;
    }
    const user = data.user || data.account || {};
    $("accountNotice").textContent = "This request will be linked to your signed-in account: " + (user.email || "verified account") + ".";
    if (user.full_name) $("customerName").value = user.full_name;
    await Promise.all([loadCsrf(), loadCurrencyOptions()]);
  }

  $("countryCode").addEventListener("change", updateCurrencyChoices);
  $("currencyCode").addEventListener("change", refreshQuote);

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!form.reportValidity()) return;

    const button = $("submitRequest");
    button.disabled = true;
    $("feedback").textContent = "Submitting your request to the PhishGuard admin…";
    try {
      const currentQuote = await refreshQuote();
      if (!currentQuote) throw new Error("A current subscription quote is required before submitting.");
      const amountLabel = formatMoney(currentQuote.amount, currentQuote.currency_code);
      if (!window.confirm("You are requesting the " + currentQuote.plan_id.toUpperCase() +
          " plan for " + amountLabel + ". Base price: " +
          formatMoney(currentQuote.base_amount_usd, "USD") +
          ". Continue with this locked quote?")) {
        button.disabled = false;
        return;
      }
      if (!csrfToken) await loadCsrf();
      const response = await fetch("/api/billing/requests", {
        method:"POST",
        credentials:"same-origin",
        cache:"no-store",
        headers:{"Content-Type":"application/json", "X-CSRF-Token":csrfToken},
        body:JSON.stringify({
          plan_id:$("selectedPlan").value,
          customer_name:$("customerName").value.trim(),
          phone_number:$("phoneNumber").value.trim(),
          payment_method:$("paymentMethod").value,
          message:$("message").value.trim(),
          country_code:$("countryCode").value,
          currency_code:$("currencyCode").value
        })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Could not submit your request.");

      $("feedback").textContent = "Request #" + data.request_id + " has been submitted.";
      $("prepareEmailLink").href = "/subscription/request/" + encodeURIComponent(data.request_id) + "/email";
      $("requestSuccess").hidden = false;
      form.querySelectorAll("input,select,textarea,button").forEach(el => {
        if (el.type !== "hidden") el.disabled = true;
      });
      $("requestSuccess").scrollIntoView({behavior:"smooth", block:"center"});
    } catch (error) {
      $("feedback").textContent = error.message;
      button.disabled = false;
    }
  });

  init().catch(error => {
    $("accountNotice").textContent = error.message;
    $("submitRequest").disabled = true;
    $("quoteStatus").textContent = error.message;
  });
})();