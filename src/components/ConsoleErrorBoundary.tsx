import { Component, type ErrorInfo, type ReactNode } from 'react';

interface Props {
  readonly children: ReactNode;
  readonly onReset?: () => void;
}

interface State {
  readonly hasError: boolean;
}

export class ConsoleErrorBoundary extends Component<Props, State> {
  public override state: State = { hasError: false };

  public static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  public override componentDidCatch(error: Error, _info: ErrorInfo): void {
    // Log minimal non-PII fault type without leaking binary contents or stack traces to UI
    console.error('X-Ray terminal render fault:', error.name);
  }

  private readonly handleReset = (): void => {
    this.setState({ hasError: false });
    this.props.onReset?.();
  };

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <main className="console-shell">
          <div className="error-alert" role="alert">
            <div>
              <h1 className="section-title">X-Ray Terminal Fault Recovered</h1>
              <p>An unexpected binary inspection fault occurred in memory.</p>
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={this.handleReset}
            >
              Reset Scanner
            </button>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
