use crate::rules::{self, IDLE_CHOICES};
use js_sys::{Function, Promise, Reflect};
use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// The app's side: the object React builds from useSecure().
#[derive(Clone)]
struct Backend(JsValue);

impl Backend {
    fn idle_minutes(&self) -> Option<u32> {
        let info = Reflect::get(&self.0, &"lockInfo".into()).ok()?;
        if info.is_null() || info.is_undefined() {
            return None;
        }
        Reflect::get(&info, &"idle_minutes".into()).ok()?.as_f64().map(|m| m as u32).or(Some(rules::DEFAULT_IDLE))
    }

    async fn call(&self, name: &str, args: &[JsValue]) -> Result<(), String> {
        let f: Function = Reflect::get(&self.0, &name.into()).map_err(|_| format!("{name} is missing"))?.dyn_into().map_err(|_| format!("{name} is not a function"))?;
        let out = f.apply(&self.0, &args.iter().cloned().collect()).map_err(message)?;
        if let Ok(p) = out.dyn_into::<Promise>() {
            JsFuture::from(p).await.map_err(message)?;
        }
        Ok(())
    }
}

/// An error's message, as React shows `err.message`.
fn message(e: JsValue) -> String {
    Reflect::get(&e, &"message".into()).ok().and_then(|m| m.as_string()).unwrap_or_else(|| "Something went wrong.".into())
}

#[derive(Clone, Default, PartialEq)]
struct Status {
    busy: bool,
    msg: String,
    error: String,
}

/// Mount the section into `el`. Call again with a fresh backend when the lock changes (React
/// re-renders on useSecure() changes; here the wrapper remounts). Returns a function that unmounts
/// the section and frees what it holds: call it before removing `el` or mounting again. Until
/// then the section stays live.
#[wasm_bindgen]
pub fn mount_lock_section(el: web_sys::HtmlElement, backend: JsValue) -> JsValue {
    let backend = Backend(backend);
    let handle = leptos::mount::mount_to(el, move || view! { <LockSection backend=backend.clone() /> });
    Closure::once_into_js(move || drop(handle))
}

#[component]
fn LockSection(backend: Backend) -> impl IntoView {
    let initial = backend.idle_minutes();
    let (lock_on, set_lock_on) = signal(initial);
    let (editing, set_editing) = signal(false);
    let (first, set_first) = signal(String::new());
    let (second, set_second) = signal(String::new());
    let (idle, set_idle) = signal(initial.unwrap_or(rules::DEFAULT_IDLE));
    let (status, set_status) = signal(Status::default());

    let run = {
        let backend = backend.clone();
        move |name: &'static str, args: Vec<JsValue>, ok: String, after: Box<dyn FnOnce()>, undo: Box<dyn FnOnce()>| {
            let backend = backend.clone();
            set_status.set(Status { busy: true, ..Default::default() });
            spawn_local(async move {
                match backend.call(name, &args).await {
                    Ok(()) => {
                        after();
                        set_status.set(Status { msg: ok, ..Default::default() });
                    }
                    Err(error) => {
                        undo();
                        set_status.set(Status { error, ..Default::default() });
                    }
                }
            });
        }
    };

    let save = {
        let run = run.clone();
        move |ev: leptos::ev::SubmitEvent| {
            ev.prevent_default();
            let (a, b) = (first.get_untracked(), second.get_untracked());
            if let Err(error) = rules::check(&a, &b) {
                set_status.set(Status { error: error.into(), ..Default::default() });
                return;
            }
            let minutes = idle.get_untracked();
            let was_on = lock_on.get_untracked().is_some();
            run(
                "setPasscode",
                vec![a.into(), minutes.into()],
                rules::saved_message(was_on).into(),
                Box::new(move || {
                    set_first.set(String::new());
                    set_second.set(String::new());
                    set_editing.set(false);
                    set_lock_on.set(Some(minutes));
                }),
                Box::new(|| {}),
            );
        }
    };

    let options = |selected: u32| {
        IDLE_CHOICES
            .iter()
            .map(|&m| view! { <option value=m.to_string() selected=m == selected>{rules::idle_label(m)}</option> })
            .collect_view()
    };

    let on_view = {
        let run = run.clone();
        move || {
            let run_idle = run.clone();
            let run_off = run.clone();
            let backend = backend.clone();
            let minutes = lock_on.get().unwrap_or(rules::DEFAULT_IDLE);
            view! {
                <div class="space-y-3">
                    <p class="flex items-center gap-1.5 text-primary">"On."</p>
                    <div class="max-w-xs space-y-1.5">
                        <label for="lock-idle" class="text-sm font-medium">"Lock after"</label>
                        <select
                            id="lock-idle"
                            class="flex h-10 w-full rounded-md border border-input bg-background px-3 text-sm"
                            disabled=move || status.get().busy
                            prop:value=move || idle.get().to_string()
                            on:change=move |ev| {
                                let m: u32 = event_target_value(&ev).parse().unwrap_or(rules::DEFAULT_IDLE);
                                // If saving fails, put the choice back to the time still in use.
                                let saved = lock_on.get_untracked().unwrap_or(rules::DEFAULT_IDLE);
                                set_idle.set(m);
                                run_idle(
                                    "setLockIdle",
                                    vec![m.into()],
                                    "Saved.".into(),
                                    Box::new(move || set_lock_on.set(Some(m))),
                                    Box::new(move || set_idle.set(saved)),
                                );
                            }
                        >
                            {options(minutes)}
                        </select>
                    </div>
                    <div class="flex flex-wrap gap-2">
                        <button type="button" class="btn-outline" on:click=move |_| {
                            let backend = backend.clone();
                            spawn_local(async move { let _ = backend.call("lockNow", &[]).await; });
                        }>"Lock now"</button>
                        <button type="button" class="btn-outline" on:click=move |_| {
                            set_editing.set(true);
                            set_status.set(Status::default());
                        }>"Change passcode"</button>
                        <button type="button" class="btn-ghost text-destructive" disabled=move || status.get().busy on:click=move |_| {
                            run_off("removePasscode", vec![], rules::TURNED_OFF.into(), Box::new(move || set_lock_on.set(None)), Box::new(|| {}));
                        }>"Turn off"</button>
                    </div>
                </div>
            }
        }
    };

    let form_view = move || {
        let on = lock_on.get().is_some();
        view! {
            <form on:submit=save.clone() class="max-w-sm space-y-3">
                <div class="space-y-1.5">
                    <label for="passcode-new" class="text-sm font-medium">{if on { "New passcode" } else { "Passcode" }}</label>
                    <input id="passcode-new" type="password" autocomplete="new-password" class="input"
                        aria-describedby="passcode-hint"
                        prop:value=first on:input=move |ev| set_first.set(event_target_value(&ev)) />
                    <p id="passcode-hint" class="text-xs text-muted-foreground">
                        {format!("At least {} characters. A few unrelated words make a strong one.", rules::MIN_PASSCODE_CHARS)}
                    </p>
                </div>
                <div class="space-y-1.5">
                    <label for="passcode-again" class="text-sm font-medium">"Type it again"</label>
                    <input id="passcode-again" type="password" autocomplete="new-password" class="input"
                        prop:value=second on:input=move |ev| set_second.set(event_target_value(&ev)) />
                </div>
                <Show when=move || !on>
                    <div class="space-y-1.5">
                        <label for="lock-idle-new" class="text-sm font-medium">"Lock after"</label>
                        <select id="lock-idle-new" class="flex h-10 w-full rounded-md border border-input bg-background px-3 text-sm"
                            on:change=move |ev| set_idle.set(event_target_value(&ev).parse().unwrap_or(rules::DEFAULT_IDLE))>
                            {options(idle.get_untracked())}
                        </select>
                    </div>
                </Show>
                <div class="flex gap-2">
                    <button type="submit" class="btn-primary"
                        disabled=move || !rules::can_submit(status.get().busy, &first.get(), &second.get())>
                        {move || if status.get().busy { "Encrypting…" } else if on { "Change passcode" } else { "Turn on" }}
                    </button>
                    <Show when=move || editing.get()>
                        <button type="button" class="btn-ghost" on:click=move |_| {
                            set_editing.set(false);
                            set_first.set(String::new());
                            set_second.set(String::new());
                        }>"Cancel"</button>
                    </Show>
                </div>
            </form>
        }
    };

    view! {
        <section class="card-cv p-5 sm:p-6" aria-labelledby="lock-title">
            <h2 id="lock-title" class="text-xl font-semibold">"Passcode lock"</h2>
            <p class="mt-1 text-sm text-muted-foreground">
                "Encrypts this browser's copy of your keys with a passcode, and locks after a while without use."
            </p>
            <div class="mt-5 space-y-4 text-sm">
                <p class="text-muted-foreground">
                    "While it's locked, your keys aren't in memory and your conversations aren't shown. It's for this browser only: set one on each device you want locked. There's no way to recover a forgotten passcode; you'd set this browser up again from another device or with your recovery phrase. Someone who copies this browser's files can still try guesses, so a longer passcode is stronger."
                </p>
                {move || if lock_on.get().is_some() && !editing.get() { on_view().into_any() } else { form_view().into_any() }}
                <Show when=move || !status.get().error.is_empty()>
                    <div role="alert" class="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">
                        {move || status.get().error}
                    </div>
                </Show>
                <Show when=move || !status.get().msg.is_empty()>
                    <p class="text-primary">{move || status.get().msg}</p>
                </Show>
            </div>
        </section>
    }
}
