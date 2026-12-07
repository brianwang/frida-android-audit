// Minimal declarations for the Frida runtime globals the agent uses.
// The full frida-gum typings are not installed to keep the agent build
// dependency small; these declarations give frida-compile enough to
// type-check our own code.

declare function send(message: any): void;

declare type NativePointer = any;
declare const NativePointer: any;

declare const Interceptor: any;
declare const Process: any;
declare const Module: any;
